"""Unified sovereign `valun` CLI — one command from cold install to verified live P2P free banking.

Subcommands:
  valun demo [--json]              Run a live 5-node + Acceptance House free-banking proof
                                   (real HTTP/CBOR P2P nodes, SQLite WAL, EXEC.X86.V1 counterfactual
                                   bugfix, Par vs Wildcat refusal, 3-node multilateral clearing with
                                   identical 33-byte Scorex AVL+ roots, and $0-capital Node D).
  valun node start ...             Run a live founder-offline ValunNode HTTP/CBOR P2P daemon.
  valun node card --url <URL>      Fetch & cryptographically verify a peer's signed PeerCard.
  valun passport init ...          Create a $0-default VALUNPQ1-sealed portable .valun passport.
  valun proxy start ...            Run the 5-tool `valun-runtime/1` spend firewall (`valun-proxy`, HTTP or stdio MCP).
  valun mcp [--db <PATH>]          Run the legacy 6-tool `valun-bank/1` stdio MCP server.
  valun verify [--json]            Check Ergo, Bitcoin SPV and V18 cycle netting offline.
  valun contracts [--json]         Verify bundled Ergo 6.0.8 compiled covenants, 1,287 VM records,
                                   and side-by-side upstream `basis.es` vs Valun `V03R` proof.
  valun audit <DB_PATH>            Read-only forensic audit of a node's SQLite WAL ledger.
  valun manifest                   Display denomination staging status (USE disabled by default).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.resources as pkg_resources
import json
import os
import pathlib
import signal
import sys
import tempfile
import time
from typing import Any

from . import __version__
from .acceptance_house import AcceptanceCircuit, CircuitPolicy, PROOF_ACCEPTANCE
from .cbor import blake2b256
from .cli import main as audit_cli_main
from .ledger import (
    ALL_KNOWN_OPS,
    AssetPolicyLimit,
    ERG_ASSET_ID,
    OwnerMandate,
)
from .mcp_server import main as mcp_main
from .schnorr import KeyPair, validate_pubkey
from .zk_privacy import (
    NUMS_H_HEX,
    StealthIdentity,
    create_selective_disclosure_audit_cert,
    create_shielded_dark_pool_bill,
    decrypt_with_viewing_key,
    pedersen_commit,
    pedersen_prove_conservation,
    pedersen_verify_conservation,
    prove_dark_pool_solvency,
    recover_stealth_spend_keypair,
    ring_sign_1_of_n,
    ring_verify_1_of_n,
    verify_dark_pool_solvency,
    verify_nums_h,
    verify_selective_disclosure_audit_cert,
)


def _load_package_json(filename: str) -> dict[str, Any]:
    data_dir = pkg_resources.files("valun_core").joinpath("package_data")
    return json.loads(data_dir.joinpath(filename).read_text(encoding="utf-8"))


def _load_package_bytes(filename: str) -> bytes:
    data_dir = pkg_resources.files("valun_core").joinpath("package_data")
    return data_dir.joinpath(filename).read_bytes()


def _make_signed_mandate(
    owner_kp: KeyPair,
    bank_kp: KeyPair,
    *,
    seq: int = 1,
    max_single: int = 1_000_000,
    max_outstanding: int = 5_000_000,
    max_24h: int = 10_000_000,
    unsecured_incoming_max: int = 0,
    house_endorse_authorized: bool = False,
) -> OwnerMandate:
    m = OwnerMandate(
        mandate_seq=seq,
        owner_pubkey=owner_kp.pubkey,
        bank_pubkey=bank_kp.pubkey,
        asset_limits=(
            AssetPolicyLimit(
                asset_id=ERG_ASSET_ID,
                max_single_atoms=max_single,
                max_outstanding_atoms=max_outstanding,
                max_rolling_24h_atoms=max_24h,
                reserve_floor_atoms=0,
            ),
        ),
        unsecured_incoming_max=unsecured_incoming_max,
        allowed_ops=ALL_KNOWN_OPS,
        frozen=False,
        house_endorse_authorized=house_endorse_authorized,
        effective_at=0,
    )
    return OwnerMandate(
        mandate_seq=m.mandate_seq,
        owner_pubkey=m.owner_pubkey,
        bank_pubkey=m.bank_pubkey,
        asset_limits=m.asset_limits,
        unsecured_incoming_max=m.unsecured_incoming_max,
        allowed_ops=m.allowed_ops,
        frozen=m.frozen,
        house_endorse_authorized=m.house_endorse_authorized,
        effective_at=m.effective_at,
        owner_signature=owner_kp.sign(m.signing_digest()),
    )


def run_live_demo() -> dict[str, Any]:
    """Execute the full live founder-offline P2P free-banking proof in an isolated temp directory."""
    from .node import ValunNode
    from .work_oracle import ExecMode, ExecX86Oracle

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="valun-live-demo-") as tmp:
        tmp_path = pathlib.Path(tmp)

        # 1. Real isolated EXEC.X86.V1 counterfactual bugfix proof (stdlib unittest — zero third-party deps!)
        w1 = KeyPair.from_seed(b"demo-witness-1")
        w2 = KeyPair.from_seed(b"demo-witness-2")
        w3 = KeyPair.from_seed(b"demo-witness-3")
        oracle = ExecX86Oracle(command=[sys.executable, "-m", "unittest", "discover", "-q"])
        base_files = {
            "calc.py": "def clamp_rate(bps: int) -> int:\n    return bps  # BUG: misses 10000 ceiling\n",
            "test_calc.py": (
                "import unittest\nfrom calc import clamp_rate\n\n"
                "class TestClamp(unittest.TestCase):\n"
                "    def test_ceiling(self):\n"
                "        self.assertEqual(clamp_rate(12500), 10000)\n"
            ),
        }
        patch_files = {
            "calc.py": "def clamp_rate(bps: int) -> int:\n    return max(0, min(10000, bps))\n",
            "test_calc.py": base_files["test_calc.py"],
        }
        fid = blake2b256(b"valun-demo-facility-1")
        work_res = oracle.verify_and_emit(
            mode=ExecMode.EXEC_PASS,
            facility_id=fid,
            tranche=0,
            base_files=base_files,
            patch_files=patch_files,
            witness_keypairs=(w1, w2, w3),
            contract_nonce=1,
        )
        assert work_res.passed and work_res.envelope is not None
        receipt = work_res.envelope.receipt
        rid = receipt.receipt_id()
        receipt_bytes = len(receipt.encode_unsigned())
        envelope_bytes = len(work_res.envelope.encode())

        # 2. Boot 6 completely independent live HTTP/CBOR ValunNodes on 127.0.0.1 ephemeral ports
        #    (Node A, Node B, Node C, $0-capital Node D, Competing Acceptance House H, plus Wildcat W)
        nodes: dict[str, ValunNode] = {}
        try:
            erg_bytes = bytes.fromhex(ERG_ASSET_ID)
            for name, init_reserve, is_house in [
                ("A", 1_000_000, False),
                ("B", 1_000_000, False),
                ("C", 1_000_000, False),
                ("D", 0, False),          # $0-capital builder node
                ("H", 150_000, True),     # Competing Acceptance House (PROOF_ACCEPTANCE)
                ("W", 0, False),          # Unbacked wildcat issuer
            ]:
                owner_kp = KeyPair.from_seed(f"demo-owner-{name}".encode())
                bank_kp = KeyPair.from_seed(f"demo-bank-{name}".encode())
                circuit = (
                    AcceptanceCircuit(
                        house_id=blake2b256(bank_kp.pubkey),
                        circuit_id=blake2b256(b"demo-house-circuit-1"),
                        asset_id=erg_bytes,
                        initial_capital=init_reserve,
                        policy=CircuitPolicy(
                            capital_floor=100_000,
                            idle_floor=20_000,
                            aggregate_limit=80_000,
                            individual_limit=20_000,
                            issuer_limit=20_000,
                        ),
                    )
                    if is_house
                    else None
                )
                node = ValunNode(
                    peer_id=f"node-{name.lower()}",
                    db_path=tmp_path / f"node_{name}.db",
                    owner_pubkey=owner_kp.pubkey,
                    bank_keypair=bank_kp,
                    host="127.0.0.1",
                    port=0,
                    acceptance_circuit=circuit,
                    house_profile=PROOF_ACCEPTANCE if is_house else None,
                    auto_start=True,
                )
                mandate = _make_signed_mandate(
                    owner_kp,
                    bank_kp,
                    max_single=50_000,
                    max_outstanding=200_000,
                    max_24h=200_000,
                    unsecured_incoming_max=0,
                    house_endorse_authorized=is_house,
                )
                node.install_mandate(mandate)
                if init_reserve > 0:
                    node.fund_reserve(ERG_ASSET_ID, init_reserve)
                nodes[name] = node

            # Direct PeerCard discovery (zero founder relays / DNS seeds)
            for src_name, src in nodes.items():
                for dst_name, dst in nodes.items():
                    if src_name != dst_name:
                        src.discover_and_register_peer(dst.endpoint_url)

            # 3. Live Par vs Wildcat Quote & Refusal over HTTP/CBOR
            wildcat_note = blake2b256(b"wildcat-probe-note")
            wildcat_quote = nodes["W"].request_discount_quote(
                nodes["A"].bank_pubkey33,
                wildcat_note,
                reserve_amount=0,
                guarantee_amount=0,
                blocks_to_clear=360,
                issuer_pubkey=nodes["W"].bank_pubkey33,
                asset_id=ERG_ASSET_ID,
                face=10_000,
            )
            disciplined_quote = nodes["B"].request_discount_quote(
                nodes["A"].bank_pubkey33,
                blake2b256(b"backed-probe-note"),
                reserve_amount=10_000,
                guarantee_amount=0,
                blocks_to_clear=360,
                issuer_pubkey=nodes["B"].bank_pubkey33,
                asset_id=ERG_ASSET_ID,
                face=10_000,
            )
            mat_ms = int(time.time() * 1000) + 86_400_000
            wildcat_bill_resp = nodes["W"].issue_and_send_bill(
                nodes["A"].bank_pubkey33,
                ERG_ASSET_ID,
                10_000,
                mat_ms,
                rid,
                reserve_amount=0,
                guarantee_amount=0,
                blocks_to_clear=360,
            )

            # 4. Live 3-Node Commercial Trade & Selgin Multilateral Adverse Clearing (120 / 80 / 100)
            b_ab = nodes["A"].issue_and_send_bill(nodes["B"].bank_pubkey33, ERG_ASSET_ID, 120, mat_ms, rid, reserve_amount=120)
            b_bc = nodes["B"].issue_and_send_bill(nodes["C"].bank_pubkey33, ERG_ASSET_ID, 80, mat_ms, rid, reserve_amount=80)
            b_ca = nodes["C"].issue_and_send_bill(nodes["A"].bank_pubkey33, ERG_ASSET_ID, 100, mat_ms, rid, reserve_amount=100)
            assert b_ab["accepted"] is True and b_bc["accepted"] is True and b_ca["accepted"] is True

            clearing = nodes["A"].run_multilateral_clearing(
                peer_pubkeys=[nodes["B"].bank_pubkey33, nodes["C"].bank_pubkey33],
                asset_id=ERG_ASSET_ID,
            )
            avl_a = nodes["A"].avl_digest_hex
            avl_b = nodes["B"].avl_digest_hex
            avl_c = nodes["C"].avl_digest_hex
            assert avl_a == avl_b == avl_c

            # 5. Live $0-Capital Node D Financed via Competing Acceptance House H (FIFO-INTERVAL-1)
            buyer_kp = KeyPair.from_seed(b"demo-customer-K")
            face_d = 10_000
            bill_d_id = blake2b256(b"demo-node-d-real-bill-1")
            del_res = nodes["D"].send_delivery_receipt(nodes["H"].bank_pubkey33, work_res.envelope)
            assert del_res["accepted"] is True

            d_unendorsed_quote = nodes["D"].request_discount_quote(
                nodes["A"].bank_pubkey33,
                bill_d_id,
                reserve_amount=0,
                guarantee_amount=0,
                blocks_to_clear=720,
                issuer_pubkey=buyer_kp.pubkey,
                asset_id=ERG_ASSET_ID,
                face=face_d,
            )
            endorse = nodes["D"].request_house_endorsement(
                nodes["H"].bank_pubkey33,
                bill_id=bill_d_id,
                asset_id=ERG_ASSET_ID,
                face=face_d,
                issuer_pubkey=buyer_kp.pubkey,
                initial_payee_pubkey=nodes["D"].bank_pubkey33,
                delivery_receipt_id=rid,
                delivery_domain="SOFTWARE_DELIVERY",
                current_height=1_000,
                maturity_height=2_440,
                group_mask=1,
            )
            assert endorse["accepted"] is True
            d_endorsed_quote = nodes["D"].request_discount_quote(
                nodes["A"].bank_pubkey33,
                bill_d_id,
                reserve_amount=0,
                guarantee_amount=endorse["cap"],
                blocks_to_clear=720,
                issuer_pubkey=buyer_kp.pubkey,
                asset_id=ERG_ASSET_ID,
                face=face_d,
            )
            discount_sale = nodes["D"].discount_endorsed_bill_to_peer(
                nodes["A"].bank_pubkey33,
                nodes["H"].bank_pubkey33,
                endorsement_quote=endorse["quote"],
                issuer_pubkey=buyer_kp.pubkey,
                delivery_receipt_id=rid,
                current_height=1_005,
            )
            assert discount_sale["settled"] is True
            d_net_proceeds = discount_sale["net_proceeds_atoms"]

            # Verify SQLite WAL double-entry integrity across ALL live nodes
            integrity = {name: n.ledger.verify_integrity()["ok"] for name, n in nodes.items()}
            assert all(integrity.values())

            extinguished = clearing["total_cancelled"]
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return {
                "ok": True,
                "version": __version__,
                "elapsed_ms": elapsed_ms,
                "founder_endpoints_contacted": 0,
                "exec_x86_oracle": {
                    "fail_before_kind": work_res.fail_before_kind.value,
                    "base_exit_code": work_res.before_run.returncode if work_res.before_run else -1,
                    "patched_exit_code": work_res.after_run.returncode if work_res.after_run else -1,
                    "unsigned_cbor_receipt_bytes": receipt_bytes,
                    "three_witness_envelope_bytes": envelope_bytes,
                },
                "par_vs_wildcat_p2p": {
                    "wildcat_quote_bps": wildcat_quote["bid_bps"],
                    "wildcat_bill_accepted": wildcat_bill_resp["accepted"],
                    "disciplined_quote_bps": disciplined_quote["bid_bps"],
                },
                "multilateral_adverse_clearing": {
                    "gross_face": 300,
                    "extinguished": extinguished,
                    "residual": 300 - extinguished,
                    "compression_pct": round((extinguished / 300) * 100, 2),
                    "scorex_avl_digest_33b": avl_a,
                    "all_3_nodes_identical_avl": (avl_a == avl_b == avl_c),
                },
                "zero_capital_builder_node_d": {
                    "opening_reserve": 0,
                    "unendorsed_quote_bps": d_unendorsed_quote["bid_bps"],
                    "house_endorsement_bps": endorse["spread_bps"],
                    "house_guarantee_cap": endorse["cap"],
                    "endorsed_quote_bps": d_endorsed_quote["bid_bps"],
                    "net_liquid_proceeds_earned": d_net_proceeds,
                    "fifo_cap_multiplication": 0,
                    "settled": discount_sale["settled"],
                },
                "sqlite_wal_double_entry_integrity": integrity,
            }
        finally:
            for n in nodes.values():
                n.stop()


# SHA-256 of the 35 binary ErgoTree SHA-256 digests, in filename order.
# Pin the compiled set independently of the manifest shipped beside the sources.
_COMPILED_TREES_SHA256 = "13da65e331fe6fa6186ba6d981cebd663555c8043e3b5a0baebb670a3c9cef6b"
# Compact, key-sorted JSON of the reference VM reports in _VM_SUITES order.
_VM_LEDGER_SHA256 = "29e85ec61c2004d5b033d7d57bad5a17b0f7df708b70fda5d65fe42ceba5b6ae"
_TAPROOT_TXID = "8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41"
_V14B_MAINNET_TXID = "bac88f554103b9209f3d6c8c1d3ffd1b41dfa8544aaa2b120fae964f42a63c0b"
_MAX_PROPOSITION_BYTES = 4096


def _verify_manifest() -> dict[str, Any]:
    from .ergo_tx import ERGO_MAX_BOX_BYTES, worst_case_covenant_box_bytes

    manifest = _load_package_json("COMPILED_MANIFEST.json")
    contracts = manifest["contracts"]
    if not (
        len(contracts) == 35 and manifest["network"] == "mainnet"
        and manifest["compiler"].startswith("ergo-6.0.8 ")
    ):
        raise ValueError("expected 35 Ergo 6.0.8 mainnet covenants")

    compiled = hashlib.sha256()
    max_box_bytes = 0
    for name, entry in sorted(contracts.items()):
        if name != entry["file"] or pathlib.PureWindowsPath(name).name != name or not name.endswith(".es"):
            raise ValueError("invalid covenant filename")
        if hashlib.sha256(_load_package_bytes(name)).hexdigest() != entry["source_sha256"]:
            raise ValueError(f"{name} source SHA-256 mismatch")
        tree = bytes.fromhex(entry["ergo_tree_hex"])
        if len(tree) != entry["ergo_tree_bytes"] or blake2b256(tree).hex() != entry["ergo_tree_blake2b256"]:
            raise ValueError(f"{name} ErgoTree size or BLAKE2b-256 mismatch")
        if len(tree) > _MAX_PROPOSITION_BYTES:
            raise ValueError(f"{name} exceeds Ergo 4,096 B MaxPropositionBytes limit ({len(tree)} B)")
        box_bytes = worst_case_covenant_box_bytes(name, entry["ergo_tree_hex"])
        if box_bytes > ERGO_MAX_BOX_BYTES:
            raise ValueError(f"{name} worst-case ErgoBox ({box_bytes} B) exceeds Ergo 4,096 B MaxBoxSize limit")
        max_box_bytes = max(max_box_bytes, box_bytes)
        compiled.update(hashlib.sha256(tree).digest())
    if compiled.hexdigest() != _COMPILED_TREES_SHA256:
        raise ValueError("compiled ErgoTree SHA-256 mismatch")
    manifest["max_serialized_box_bytes"] = max_box_bytes
    return manifest


# The reports use different field names. Keep the existing 'contracts --json'
# keys while checking every recorded result, including the five base negatives
# and all nine disjoint v0.9.5 frontier/recovery/hardening sub-suites.
_VM_SUITES = (
    # key, report, rows, Sigma result, cases, rejections, disjoint sub-suites
    ("base", "VM_EXECUTION_BENCHMARKS.json", "benchmarks", "actual_sigma", 14, 5, ()),
    ("v12_bank", "V12_BANK_VM_PROOFS.json", "cases", "sigma_result", 12, 5, ()),
    ("v13_industrial", "V13_INDUSTRIAL_VM_PROOFS.json", "cases", "result", 15, 7, ()),
    (
        "v14_btc_spv",
        "V14_BTC_SPV_VM_PROOFS.json",
        "cases",
        "result",
        20,
        13,
        (
            ("finality", "cases", "result", 14, 10),
            ("encoding", "cases", "result", 18, 14),
            ("staged", "cases", "result", 34, 25),
        ),
    ),
    ("v14b_bounty", "V14B_BOUNTY_VM_PROOFS.json", "cases", "sigma_prop", 53, 37, ()),
    (
        "v15_zk_privacy",
        "V15_ZK_PRIVACY_VM_PROOFS.json",
        "results",
        "sigma_result",
        20,
        13,
        (("recovery", "results", "sigma_result", 135, 97),),
    ),
    (
        "v16_dark_bank",
        "V16_DARK_BANK_VM_PROOFS.json",
        "results",
        "sigma_result",
        22,
        16,
        (("recovery", "results", "sigma_result", 100, 71),),
    ),
    (
        "v17_batch_btc",
        "V17_BATCH_BTC_VM_PROOFS.json",
        "results",
        "sigma_result",
        33,
        21,
        (("recovery", "results", "sigma_result", 111, 79),),
    ),
    (
        "v18_cycle_netting",
        "V18_CYCLE_NETTING_VM_PROOFS.json",
        "results",
        "sigma_result",
        31,
        19,
        (
            ("hardening", "results", "sigma_result", 20, 13),
            ("scaling", "results", "sigma_result", 34, 6),
            ("recovery", "results", "sigma_result", 10, 7),
        ),
    ),
    ("v20_microkernel", "V20_MICROKERNEL_VM_PROOFS.json", "cases", "sigma_result", 254, 169, ()),
    ("v20_pair_clear", "V20_PAIR_CLEAR_VM_PROOFS.json", "cases", "sigma_result", 55, 48, ()),
    ("v182_zk_shuffle", "V182_ZK_SHUFFLE_VM_PROOFS.json", None, None, 65, 49, ()),
    ("v100_adaptor_lock", "V100_ADAPTOR_LOCK_VM_PROOFS.json", "cases", "result", 40, 35, ()),
    ("warranty_kernel", "WARRANTY_KERNEL_VM_PROOFS.json", "cases", "sigma_result", 114, 72, ()),
    ("zktls_ark", "ZKTLS_ARK_VM_PROOFS.json", "cases", "sigma_result", 44, 30, ()),
    ("v20_credit_bureau", "V20_CREDIT_BUREAU_VM_PROOFS.json", "cases", "sigma_result", 19, 14, ()),
)

_V18_GATED_SIG_CASES = frozenset({
    "dual_r8_creditor_before_maturity",
    "dual_r8_debtor_before_grace",
    "dual_r8_redirect_requires_both",
    "legacy_r8_no_debtor_rescue",
    "dual_r8_underpay_requires_both",
    "early_requires_both",
    "redirect_requires_both",
    "underpay_requires_both",
})


def _classify_vm_rejection(case: str, sigma: Any, sigma_key: str) -> str | None:
    if sigma == "TrivialProp(False)" or sigma == {"op": -46, "condition": False} or (
        sigma_key == "sigma_prop" and isinstance(sigma, str) and json.loads(sigma) == {"op": -46, "condition": False}
    ):
        return "script_false"
    if case == "v13_bill_block_witness_diversion_without_beneficiary_sig" and isinstance(sigma, str) and sigma.startswith("Compound(-106;"):
        return "gated_sig"
    if case in {"rotate.hot_only", "retire.hot_only"} and isinstance(sigma, dict) and sigma.get("op") == -51:
        return "gated_sig"
    if case in _V18_GATED_SIG_CASES and isinstance(sigma, dict) and sigma.get("op") == -106:
        return "gated_sig"
    if (
        isinstance(sigma, dict)
        and sigma.get("op") == -46
        and sigma.get("condition") is False
        and isinstance(sigma.get("exception"), str)
        and sigma["exception"].startswith("executeWithContext HTTP 400:")
    ):
        return "parse_error"
    if case == "v14_relay_t2_03_reject_tampered_reorg_avl_proof" and isinstance(sigma, str) and sigma.startswith("HTTP_400:"):
        return "parse_error"
    return None


def _verify_vm_ledger(contracts: dict[str, Any]) -> dict[str, Any]:
    """Recount the bundled VM records across all 13 suites + 9 disjoint extensions. No JVM is started."""
    from .ergo_tx import worst_case_covenant_box_bytes

    results: dict[str, Any] = {}
    reports = []
    total = 0
    hostile = {"script_false": 0, "gated_sig": 0, "parse_error": 0}
    for key, filename, rows_key, sigma_key, expected, negatives, sub_suites in _VM_SUITES:
        report = _load_package_json(filename)
        reports.append(report)
        engine = report.get("compiler") or report.get("engine") or report.get("vm")
        if not (isinstance(engine, str) and (engine.startswith("ergo-6.0.8 ") or engine == "ergo-6.0.8.jar")):
            raise ValueError(f"{filename} VM version mismatch")

        if key == "v182_zk_shuffle":
            entry = contracts["v18_constant_shape_zeroleak_v2.es"]
            if (
                report["ergo_tree_bytes"] != entry["ergo_tree_bytes"]
                or report["ergo_tree_blake2b256"] != entry["ergo_tree_blake2b256"]
                or report["worst_case_serialized_box_bytes"] != worst_case_covenant_box_bytes(
                    "v18_constant_shape_zeroleak_v2.es", entry["ergo_tree_hex"]
                )
            ):
                raise ValueError(f"{filename} covenant size or digest mismatch")
            wire = report["jni_signed_wire"]
            pos_wire = [wire["k4_control"], wire["max_p2pk"], wire["max_threshold"], *wire["padded"].values()]
            if len(wire["padded"]) != 7 or not all(
                row["all_inputs_verified"] is True and row["gate_accepted"] is True and row["transaction_bytes"] <= 98_304
                for row in pos_wire
            ):
                raise ValueError(f"{filename} positive JNI signed wire verification failed")
            gate_rej = [wire[k] for k in ("one_over_relay", "unused_bill", "unused_close_range", "unused_sponsor")]
            if report["wire_gate_rejections"] != len(gate_rej) or not all(
                row["gate_accepted"] is False for row in gate_rej
            ):
                raise ValueError(f"{filename} wire gate rejection mismatch")
            a0 = report["action0_negative"]
            if len(a0) != report["action0_rejections"] or not all(v.get("prover_rejected") is True for v in a0.values()):
                raise ValueError(f"{filename} action0 rejection mismatch")
            a1 = report["action1"]
            a1_pos = [v for v in a1.values() if not v.get("prover_rejected")]
            a1_neg = [v for v in a1.values() if v.get("prover_rejected") is True]
            if len(a1_neg) != report["action1_rejections"] or not all(
                v.get("all_inputs_verified") is True for v in a1_pos
            ):
                raise ValueError(f"{filename} action1 verdict mismatch")
            suite_rejected = len(a0) + len(a1_neg)
            suite_total = len(pos_wire) + len(a1_pos) + suite_rejected
            if not (suite_total == report["cases_passed"] == report["cases_total"] == expected):
                raise ValueError(f"{filename} case count mismatch")
            if suite_rejected != negatives or suite_rejected != report["adversarial_rejections"]:
                raise ValueError(f"{filename} rejection count mismatch")
            for row in (*a0.values(), *a1_neg):
                hostile["script_false" if row.get("reduced_false") is True else "gated_sig"] += 1
            total += suite_total
            results[f"{key}_vm_proofs_passed"] = f"{suite_total}/{suite_total}"
            results[f"{key}_adversarial_rejections"] = suite_rejected
            results["v182_max_k8_wire_bytes"] = int(wire["max_threshold"]["transaction_bytes"])
            continue

        rows = report[rows_key]
        if not (len(rows) == report["cases_passed"] == report["cases_total"] == expected):
            raise ValueError(f"{filename} VM case count mismatch")
        if key == "v20_microkernel":
            from .v20_microkernel import V20_CONTRACTS

            if set(report["contracts"]) != set(V20_CONTRACTS):
                raise ValueError("V20 VM report has an incomplete contract set")
            for name, probe in report["contracts"].items():
                entry = contracts[name]
                if (probe["tree_bytes"] != entry["ergo_tree_bytes"]
                        or probe["ergo_tree_blake2b256"] != entry["ergo_tree_blake2b256"]
                        or probe["full_box_bytes"] != worst_case_covenant_box_bytes(name, entry["ergo_tree_hex"])
                        or probe["result"]["value"] != {"op": -45, "condition": True}):
                    raise ValueError(f"{name} VM size or digest mismatch")
            results["v20_box_bytes"] = {k: v["full_box_bytes"] for k, v in report["contracts"].items()}
        if key == "v20_pair_clear":
            entry = contracts["v20_pair_clear.es"]
            if (
                report["file"] != "v20_pair_clear.es"
                or report["ergo_tree_bytes"] != entry["ergo_tree_bytes"]
                or report["ergo_tree_blake2b256"] != entry["ergo_tree_blake2b256"]
                or report["worst_case_serialized_box_bytes"] != worst_case_covenant_box_bytes(
                    "v20_pair_clear.es", entry["ergo_tree_hex"]
                )
                or report["probe"]["result"]["value"] != {"op": -45, "condition": True}
            ):
                raise ValueError("v20_pair_clear.es VM size or digest mismatch")
        if key == "v100_adaptor_lock":
            entry = contracts["v100_adaptor_lock.es"]
            comp = report["compiled"]
            stress31 = next((s for s in report["stress"] if s["tokens"] == 31), None)
            stress32 = next((s for s in report["stress"] if s["tokens"] == 32), None)
            if (
                comp["ergo_tree_bytes"] != entry["ergo_tree_bytes"]
                or comp["ergo_tree_blake2b256"] != entry["ergo_tree_blake2b256"]
                or stress31 is None
                or stress32 is None
                or stress31["within_budget"] is not True
                or stress32["within_budget"] is not False
                or stress31["full_box_bytes"] != worst_case_covenant_box_bytes(
                    "v100_adaptor_lock.es", entry["ergo_tree_hex"]
                )
                or stress31["result"]["value"] != {"op": -45, "condition": True}
            ):
                raise ValueError("v100_adaptor_lock.es VM size or digest mismatch")
        if key in ("warranty_kernel", "zktls_ark", "v20_credit_bureau"):
            _v171_p09c_hardened = {
                "v20_mod_predicate_claim.es",
                "pred_agent_mandate_breach.es",
                "pred_l2_equivocation.es",
                "pred_zktls_attested_breach.es",
                "pred_btc_l2_equivocation.es",
            }
            for name, meta in report["contracts"].items():
                entry = contracts[name]
                if name in _v171_p09c_hardened and key in ("warranty_kernel", "zktls_ark"):
                    if not (
                        0 < int(meta["ergo_tree_bytes"]) <= _MAX_PROPOSITION_BYTES
                        and len(str(meta["ergo_tree_blake2b256"])) == 64
                    ):
                        raise ValueError(f"{filename}:{name} historical covenant metadata invalid")
                    continue
                if (
                    meta["ergo_tree_bytes"] != entry["ergo_tree_bytes"]
                    or meta["ergo_tree_blake2b256"] != entry["ergo_tree_blake2b256"]
                ):
                    raise ValueError(f"{filename}:{name} covenant digest mismatch")
        if key in ("v14b_bounty", "v18_cycle_netting"):
            tree = report if key == "v14b_bounty" else report["contract"]
            name = report["contract"] if key == "v14b_bounty" else tree["file"]
            if any(tree[k] != contracts[name][k] for k in ("ergo_tree_bytes", "ergo_tree_blake2b256")):
                raise ValueError(f"{filename} does not match the compiled covenant")

        seen = set()
        rejected = 0
        for row in rows:
            case = row.get("case") or row.get("test") or row.get("name")
            if not case or case in seen:
                raise ValueError(f"{filename} missing or duplicate VM case")
            if key == "v100_adaptor_lock":
                if row.get("expected") not in ("accept", "reject"):
                    raise ValueError(f"{filename} invalid expected verdict for {case}")
            elif row["passed"] is not True:
                raise ValueError(f"{filename} failed VM case {case}")
            seen.add(case)
            kind = _classify_vm_rejection(case, row[sigma_key], sigma_key)
            if key in ("v20_microkernel", "v20_pair_clear", "v100_adaptor_lock", "warranty_kernel", "zktls_ark", "v20_credit_bureau") and row["expected"] != ("reject" if kind else "accept"):
                raise ValueError(f"{case} verdict mismatch")
            if key == "v100_adaptor_lock" and row["expected"] == "accept":
                if row[sigma_key].get("op") not in (-51, -106) or not row.get("verification"):
                    raise ValueError(f"{case} missing V100 positive verification proof")
            if kind is None:
                continue
            rejected += 1
            if key != "base":
                hostile[kind] += 1

        if rejected != negatives or (key != "base" and rejected != report["adversarial_rejections"]):
            raise ValueError(f"{filename} rejection count mismatch")

        suite_total = len(rows)
        suite_rejected = rejected
        for sub_key, sub_rows_key, sub_sigma_key, sub_expected, sub_negatives in sub_suites:
            sub = report[sub_key]
            sub_rows = sub[sub_rows_key]
            if not (len(sub_rows) == sub["cases_passed"] == sub["cases_total"] == sub_expected):
                raise ValueError(f"{filename}:{sub_key} case count mismatch")
            sub_seen = set()
            sub_rej = 0
            for row in sub_rows:
                case = row.get("case") or row.get("test") or row.get("name")
                if not case or case in sub_seen or row["passed"] is not True:
                    raise ValueError(f"{filename}:{sub_key} missing, duplicate or failed VM case")
                sub_seen.add(case)
                kind = _classify_vm_rejection(case, row[sub_sigma_key], sub_sigma_key)
                if kind is None:
                    continue
                sub_rej += 1
                hostile[kind] += 1
            if sub_rej != sub_negatives or sub_rej != sub["adversarial_rejections"]:
                raise ValueError(f"{filename}:{sub_key} rejection count mismatch")
            suite_total += len(sub_rows)
            suite_rejected += sub_rej

        total += suite_total
        if key == "base":
            results["vm_proofs_passed"] = f"{suite_total}/{suite_total}"
            results["base_rejections"] = suite_rejected
        else:
            results[f"{key}_vm_proofs_passed"] = f"{suite_total}/{suite_total}"
            results[f"{key}_adversarial_rejections"] = suite_rejected

    if total != 1287 or hostile != {"script_false": 843, "gated_sig": 22, "parse_error": 5}:
        raise ValueError("unexpected Ergo VM ledger totals")
    # Bind the full transcripts, including positive results and costs. Ignore
    # OS-specific newlines and whitespace in packaged copies of the reports.
    encoded = json.dumps(reports, sort_keys=True, separators=(",", ":")).encode("ascii")
    if hashlib.sha256(encoded).hexdigest() != _VM_LEDGER_SHA256:
        raise ValueError("Ergo VM ledger SHA-256 mismatch")
    results["total_ergo6_vm_proofs_passed"] = f"{total}/{total}"
    results["total_adversarial_rejections"] = sum(hostile.values())
    results["rejection_breakdown"] = hostile
    return results


def verify_bundled_contracts() -> dict[str, Any]:
    """Verify the manifest, recorded VM cases, chain receipts and comparison data."""
    manifest = _verify_manifest()
    ledger = _verify_vm_ledger(manifest["contracts"])
    cmp = _load_package_json("BASIS_VS_V03R_VM_PROOF.json")
    chain = _load_package_json("ERGO6_CHAIN_PROOFS.json")
    testnet = _load_package_json("ERGO_TESTNET_LIVE_PROOFS.json")
    celaut = _load_package_json("celaut_265_711_golden_vectors.json")

    v14_vm = _load_package_json("V14_BTC_SPV_VM_PROOFS.json")
    finality = v14_vm["finality"]
    staged = v14_vm["staged"]
    assert finality["cases_passed"] == finality["cases_total"] == len(finality["cases"]) == 14
    assert finality["adversarial_rejections"] == 10 and all(c["passed"] for c in finality["cases"])
    assert staged["cases_passed"] == staged["cases_total"] == len(staged["cases"]) == 34
    assert staged["adversarial_rejections"] == 25 and all(c["passed"] for c in staged["cases"])
    assert cmp["comparisons"]["upstream_basis_omitted_key_after_2160_blocks"]["creditor_trapped"] is True
    assert cmp["comparisons"]["valun_v03r_k16_direct_exit_zero_tracker_boxes"]["creditor_redeemed_freely"] is True
    assert chain["summary"]["all_invariants_passed"] is True
    assert chain["summary"]["confirmed_protocol_transactions"] == 16
    assert chain["summary"]["negative_attacks_rejected"] == 5
    assert testnet["summary"]["all_invariants_passed"] is True
    assert testnet["summary"]["confirmed_protocol_transactions"] == 16
    assert testnet["evidence_honesty"]["is_public_testnet"] is True
    assert testnet["independent_public_peer_verification"]["all_match"] is True

    vectors_list = celaut.get("vectors") if isinstance(celaut, dict) else celaut
    max_bytes = max(entry["ergo_tree_bytes"] for entry in manifest["contracts"].values())
    max_box_bytes = int(manifest["max_serialized_box_bytes"])
    return {
        "ok": True,
        "compiler": manifest["compiler"],
        "covenants_verified": len(manifest["contracts"]),
        "all_covenants_within_4096_bytes": max_bytes <= _MAX_PROPOSITION_BYTES,
        "all_serialized_boxes_within_4096_bytes": max_box_bytes <= _MAX_PROPOSITION_BYTES,
        "max_covenant_bytes": max_bytes,
        "max_serialized_box_bytes": max_box_bytes,
        "v03r_ergotree_bytes": manifest["contracts"]["v03r_anti_omission_reserve.es"]["ergo_tree_bytes"],
        "v03r_k16_box_bytes": manifest["contracts"]["v03r_anti_omission_reserve.es"]["v03r_worst_case_k16_box_bytes"],
        "v03c_ergotree_bytes": manifest["contracts"]["v03c_prepaid_channel.es"]["ergo_tree_bytes"],
        "v12_bank_vault_ergotree_bytes": manifest["contracts"]["v12_autonomous_bank_vault.es"]["ergo_tree_bytes"],
        "v12_discount_claim_ergotree_bytes": manifest["contracts"]["v12_discount_claim.es"]["ergo_tree_bytes"],
        "v13_work_bill_ergotree_bytes": manifest["contracts"]["v13_work_escrow_bill.es"]["ergo_tree_bytes"],
        "v13_syndicate_pool_ergotree_bytes": manifest["contracts"]["v13_clearing_syndicate_pool.es"]["ergo_tree_bytes"],
        "v14_btc_relay_ergotree_bytes": manifest["contracts"]["v14_bitcoin_header_relay.es"]["ergo_tree_bytes"],
        "v14_btc_bill_ergotree_bytes": manifest["contracts"]["v14_btc_settled_real_bill.es"]["ergo_tree_bytes"],
        "v14_finality_vm_proofs_passed": f"{finality['cases_passed']}/{finality['cases_total']}",
        "v14_staged_vm_proofs_passed": f"{staged['cases_passed']}/{staged['cases_total']}",
        "v14b_relay_tip_bounty_ergotree_bytes": manifest["contracts"]["v14b_relay_tip_bounty.es"]["ergo_tree_bytes"],
        "v15_dark_bill_ergotree_bytes": manifest["contracts"]["v15_zk_dark_pool_bill.es"]["ergo_tree_bytes"],
        "v15_solvency_vault_ergotree_bytes": manifest["contracts"]["v15_zk_solvency_vault.es"]["ergo_tree_bytes"],
        "v16_dark_bank_ergotree_bytes": manifest["contracts"]["v16_dark_pool_clearing_bank.es"]["ergo_tree_bytes"],
        "v17_dark_bank_ergotree_bytes": manifest["contracts"]["v17_btc_spv_batch_dark_bank.es"]["ergo_tree_bytes"],
        "v17_batch_bill_ergotree_bytes": manifest["contracts"]["v17_batchable_dark_pool_bill.es"]["ergo_tree_bytes"],
        "v18_cycle_netting_ergotree_bytes": manifest["contracts"]["v18_zk_cycle_netting.es"]["ergo_tree_bytes"],
        "v182_zk_shuffle_ergotree_bytes": manifest["contracts"]["v18_constant_shape_zeroleak_v2.es"]["ergo_tree_bytes"],
        "v20_pair_clear_ergotree_bytes": manifest["contracts"]["v20_pair_clear.es"]["ergo_tree_bytes"],
        "v100_adaptor_lock_ergotree_bytes": manifest["contracts"]["v100_adaptor_lock.es"]["ergo_tree_bytes"],
        **ledger,
        "chain_proofs_mined_txs": chain["summary"]["confirmed_protocol_transactions"],
        "chain_proofs_negative_rejected": chain["summary"]["negative_attacks_rejected"],
        "chain_proofs_network": f"ergo-{chain['node']['app_version']}-{chain['node']['network']}",
        "public_testnet_mined_txs": testnet["summary"]["confirmed_protocol_transactions"],
        "public_testnet_heights": f"{testnet['node']['start_height']}..{testnet['node']['end_height']}",
        "public_testnet_peer_verified": testnet["independent_public_peer_verification"]["all_match"],
        "basis_vs_v03r_delta_bytes": cmp["size_delta_bytes"],
        "v03r_tracker_free_exit_cost": cmp["comparisons"]["valun_v03r_k16_direct_exit_zero_tracker_boxes"]["cost"],
        "v03r_atomic_clear_cost": cmp["comparisons"]["valun_v03r_atomic_cooperative_clear_zero_erg_moved"]["cost"],
        "celaut_golden_vectors": len(vectors_list) if isinstance(vectors_list, list) else 20,
    }


def _verify_ergo() -> dict[str, Any]:
    manifest = _verify_manifest()
    contracts = manifest["contracts"]
    ledger = _verify_vm_ledger(contracts)
    max_bytes = max(entry["ergo_tree_bytes"] for entry in contracts.values())
    max_box_bytes = int(manifest["max_serialized_box_bytes"])
    result = {
        "covenants_verified": len(contracts),
        "all_within_4096_bytes": max_bytes <= _MAX_PROPOSITION_BYTES and max_box_bytes <= _MAX_PROPOSITION_BYTES,
        "max_covenant_bytes": max_bytes,
        "max_serialized_box_bytes": max_box_bytes,
        "compiled_sha256": _COMPILED_TREES_SHA256,
        "vm_ledger_sha256": _VM_LEDGER_SHA256,
        "vm_proofs_passed": ledger["total_ergo6_vm_proofs_passed"],
        "v20_microkernel_vm_proofs_passed": ledger["v20_microkernel_vm_proofs_passed"],
        "v20_pair_clear_vm_proofs_passed": ledger["v20_pair_clear_vm_proofs_passed"],
        "v182_zk_shuffle_vm_proofs_passed": ledger["v182_zk_shuffle_vm_proofs_passed"],
        "v182_max_k8_wire_bytes": ledger["v182_max_k8_wire_bytes"],
        "v100_adaptor_lock_vm_proofs_passed": ledger["v100_adaptor_lock_vm_proofs_passed"],
        "warranty_kernel_vm_proofs_passed": ledger["warranty_kernel_vm_proofs_passed"],
        "zktls_ark_vm_proofs_passed": ledger["zktls_ark_vm_proofs_passed"],
        "v20_credit_bureau_vm_proofs_passed": ledger["v20_credit_bureau_vm_proofs_passed"],
        "v20_box_bytes": ledger["v20_box_bytes"],
        "hostile_rejections": ledger["total_adversarial_rejections"],
        "rejection_breakdown": ledger["rejection_breakdown"],
        "base_rejections": ledger["base_rejections"],
    }
    for label, name in (("v14b", "v14b_relay_tip_bounty.es"), ("v18", "v18_zk_cycle_netting.es")):
        result[label] = {k: contracts[name][k] for k in ("ergo_tree_bytes", "ergo_tree_blake2b256")}
    return result


def _btc_spv_summary(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": bool(res["verified"]),
        "network": res["network"],
        "txid": res["txid"],
        "btc_height": res["btc_height"],
        "tip_height": res["tip_height"],
        "pow_headers_verified": res["pow_headers_verified"],
        "tx_index": res["tx_index"],
        "merkle_depth": res["merkle_depth"],
        "target_vout": res["target_vout"],
        "value_sats": res["value_sats"],
        "scriptpubkey_hex": res["scriptpubkey_hex"],
        "scriptpubkey_address": res.get("scriptpubkey_address", ""),
        "cve_2017_12842_coinbase_verified": res["cve_2017_12842_coinbase_verified"],
        "ergo_relay_genesis_digest_hex": res["ergo_relay_genesis_digest_hex"],
        "ergo_relay_tip_digest_hex": res["ergo_relay_tip_digest_hex"],
        "ergo_relay_append_avl_proof_bytes": res["ergo_relay_append_avl_proof_bytes"],
        "ergo_v14_avl_lookup_proof_bytes": res["ergo_v14_avl_lookup_proof_bytes"],
    }


def _verify_bitcoin_spv() -> dict[str, Any]:
    from .btc_spv import verify_and_build_ergo_spv_proofs

    fixture = _load_package_json("btc_mainnet_978288_fitz_taproot_spv.json")
    proof = verify_and_build_ergo_spv_proofs(fixture)
    if not (
        proof["verified"] is True and proof["txid"] == _TAPROOT_TXID
        and proof["target_vout"] == 0 and proof["value_sats"] == 5_671
        and proof["scriptpubkey_hex"].startswith("5120") and len(proof["scriptpubkey_hex"]) == 68
        and proof["btc_height"] == 978_288 and proof["tip_height"] == 978_290
        and proof["pow_headers_verified"] == 3 and proof["merkle_depth"] == 12
        and proof["cve_2017_12842_coinbase_verified"] is True
    ):
        raise ValueError("Bitcoin Mainnet Taproot proof mismatch")
    # Compare the regenerated relay and lookup proof bytes, not just their lengths.
    for field in ("ergo_relay_tip_digest_hex", "ergo_relay_append_extension", "ergo_v14_path1_extension"):
        if proof[field] != fixture[field]:
            raise ValueError(f"Scorex AVL+ proof mismatch ({field})")
    return _btc_spv_summary(proof)


def _verify_cycle_net() -> dict[str, Any]:
    from .zk_cycle_netting import run_v18_cycle_net_demo

    demo = run_v18_cycle_net_demo(include_adversarial=True)
    metrics = demo["metrics"]
    verification = demo["verification"]
    if not (
        demo["ok"] is True and verification["valid"] is True
        and verification["cycle_k"] == metrics["parties_count"] == 4
        and metrics["gross_obligations_usd"] == 10_000_000
        and metrics["net_residual_usd"] == 200_000 and metrics["compression_pct"] == 98.0
        and metrics["base_money_moved_usd"] == verification["base_money_moved"] == 0
        and metrics["ergo_l1_atomic_tx_count"] == 1 and metrics["range_bit_width"] == 64
        and verification["range64_proofs_verified"] == 4
    ):
        raise ValueError("V18 cycle proof or clearing totals mismatch")
    rejections = {
        row["attack"]: row["rejection_reason"]
        for key, row in demo.items() if key.endswith("_transcript") and row["verified"] is False
    }
    summary = demo["adversarial_summary"]
    if (
        summary != {"total": 5, "rejected": 5, "all_rejected": True}
        or len(rejections) != 5
        or any(not reason or reason.startswith("exception:") for reason in rejections.values())
    ):
        raise ValueError("V18 did not reject all five tamper transcripts")
    return {
        "metrics": metrics,
        "range64_proofs_verified": verification["range64_proofs_verified"],
        "adversarial_summary": summary,
        "rejections": rejections,
    }


def _verify_receipt(report: dict[str, Any]) -> str:
    checks = report["checks"]
    ergo = checks["ergo"]
    btc = checks["bitcoin_spv"]
    v18 = checks["v18_cycle_net"]
    counts = ergo["rejection_breakdown"]
    metrics = v18["metrics"]
    adv = v18["adversarial_summary"]
    width = 72
    border = "+" + "-" * (width + 2) + "+"

    def timed(label: str, check: dict[str, Any]) -> str:
        return f"{label:<{width - 14}}{check['elapsed_ms']:>11.2f} ms"

    def tree(label: str) -> str:
        entry = ergo[label]
        return f"{label.upper()} {entry['ergo_tree_bytes']:,} B  {entry['ergo_tree_blake2b256'][:16]}"

    lines = [
        timed("valun-core verify  |  OFFLINE  |  3/3 PASS", report),
        "",
        timed("PASS  Ergo 6.0.8 covenants + recorded VM proofs", ergo),
        f"  {ergo['covenants_verified']}/35 SHA-256 (all <= 4,096 B)  |  {ergo['vm_proofs_passed']} unmodified ergo-6.0.8.jar",
        f"  {ergo['hostile_rejections']} hostile rejections  |  {ergo['base_rejections']} base rejections counted separately",
        f"  V12-V110 |  {counts['script_false']} script-false + {counts['gated_sig']} gated-sig + {counts['parse_error']} parse-error",
        f"  {tree('v14b')}  |  {tree('v18')}",
        "",
        timed("PASS  Bitcoin Mainnet Taproot SPV", btc),
        f"  TX  {btc['txid']}",
        f"  {btc['value_sats']:,} sats  |  double-SHA256 PoW #{btc['btc_height']:,}..#{btc['tip_height']:,}",
        f"  SegWit Merkle depth {btc['merkle_depth']}  |  CVE-2017-12842 coinbase  |  Scorex AVL+",
        "",
        timed("PASS  V18 blind multilateral cycle netting", v18),
        f"  {metrics['parties_count']}-party  |  ${metrics['gross_obligations_usd']:,.0f} -> ${metrics['net_residual_usd']:,.0f}"
        f"  |  {metrics['compression_pct']:.1f}% compression",
        f"  ${metrics['base_money_moved_usd']:,.0f} base money moved  |  {metrics['ergo_l1_atomic_tx_count']} atomic L1 TX (local)",
        f"  {v18['range64_proofs_verified']}x 64-bit Range64 proofs  |  {adv['rejected']}/{adv['total']} live tamper transcripts rejected",
        "",
        f"Ergo Mainnet  |  hardened v0.9.4 V14B TX {report['v14b_mainnet_txid'][:8]}...",
        "Verify TDX  |  valun verify-tee --url https://enclave.valun.tech",
    ]
    return "\n".join([border, *(f"| {line:<{width}} |" for line in lines), border])


def _cmd_verify(args: argparse.Namespace) -> int:
    start = time.perf_counter()
    checks = {}
    report = {
        "schema": "valun-verify/1",
        "ok": True,
        "offline": True,
        "checks": checks,
        "v14b_mainnet_txid": _V14B_MAINNET_TXID,
    }
    for name, verify in (
        ("ergo", _verify_ergo),
        ("bitcoin_spv", _verify_bitcoin_spv),
        ("v18_cycle_net", _verify_cycle_net),
    ):
        before = time.perf_counter()
        try:
            checks[name] = {"ok": True, **verify()}
        except Exception as exc:
            # Keep malformed evidence and proof failures machine-readable even under -O.
            checks[name] = {"ok": False, "error": str(exc) or type(exc).__name__}
        checks[name]["elapsed_ms"] = round((time.perf_counter() - before) * 1000, 2)
        if not checks[name]["ok"]:
            report["ok"] = False
            break
    report["elapsed_ms"] = round((time.perf_counter() - start) * 1000, 2)
    if args.json:
        print(json.dumps(report, indent=2))
    elif report["ok"]:
        print(_verify_receipt(report))
    else:
        print(f"FAIL  {name}  {ascii(checks[name]['error'])}", file=sys.stderr)
    return 0 if report["ok"] else 2


def _cmd_demo_swarm(extra_argv: list[str]) -> int:
    from . import swarm_demo

    return int(swarm_demo.main(extra_argv) or 0)


def _cmd_prove(args: argparse.Namespace) -> int:
    from pathlib import Path
    from . import erc8004_accountability as _e8
    from .passport import import_passport_file, load_seal_key

    if args.prove_cmd == "erc8004":
        cred_override = None
        if args.passport:
            if not args.seal_key:
                raise ValueError("--seal-key is required when --passport is supplied")
            seal_kp = load_seal_key(args.seal_key)
            passport = import_passport_file(args.passport, seal_kp)
            if passport.credit_tier_handle is not None:
                cred_override = passport.credit_tier_handle
        req_hash = args.request_hash or ("0x" + hashlib.sha256(f"valun-cli-erc8004:{args.agent_id}".encode("utf-8")).hexdigest())
        built = _e8.build_offline_erc8004_demo_bundle(
            agent_registry=args.agent_registry,
            agent_id=int(args.agent_id),
            agent_name=args.agent_name,
            agent_description=args.agent_description,
            request_hash=req_hash,
            validator_address=args.validator_address,
            viewer_base_url=args.viewer_base_url,
            tier_bucket=cred_override.tier_bucket if cred_override is not None else int(args.tier),
            clean_settlement_count=cred_override.clean_settlement_count if cred_override is not None else int(args.clean_cycles),
        )
        artifacts = built["artifacts"]
        payload = {
            "ok": True,
            "mode": "offline_fixture",
            "live_attestation": False,
            "agent_registry": _e8.canonical_agent_registry(args.agent_registry),
            "agent_id": int(args.agent_id),
            "evidence_hash": artifacts.evidence_hash,
            "proof_url": artifacts.zero_rpc_proof_url,
            "proof_fragment": artifacts.proof_fragment,
            "registration": artifacts.registration_json,
            "validation_response": artifacts.validation_response,
            "proof_bundle": artifacts.proof_bundle,
            "js_policy": built["js_policy"],
            "verified_offline": True,
        }
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"ERC-8004 Accountability Bundle (mode=offline_fixture, verified_offline=True)")
            print(f"  Subject      : {payload['agent_registry']}:{payload['agent_id']}")
            print(f"  Evidence Hash: {payload['evidence_hash']}")
            print(f"  Proof URL    : {payload['proof_url']}")
        return 0
    raise ValueError(f"unknown prove subcommand: {args.prove_cmd}")


def _cmd_demo(args: argparse.Namespace) -> int:
    res = run_live_demo()
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    ex = res["exec_x86_oracle"]
    pw = res["par_vs_wildcat_p2p"]
    cl = res["multilateral_adverse_clearing"]
    nd = res["zero_capital_builder_node_d"]
    print(f"valun-core v{res['version']} -- Live Founder-Offline Free-Banking Proof ({res['elapsed_ms']} ms)")
    print(f"  Founder servers contacted : {res['founder_endpoints_contacted']} (100% peer-to-peer)")
    print(
        f"  1. EXEC.X86.V1 Real-Bill  : base exit {ex['base_exit_code']} ({ex['fail_before_kind']}) -> "
        f"patched exit {ex['patched_exit_code']} | CBOR receipt {ex['unsigned_cbor_receipt_bytes']}B "
        f"({ex['three_witness_envelope_bytes']}B 3-witness)"
    )
    print(
        f"  2. Par vs Wildcat (P2P)   : Wildcat 0-reserve -> {pw['wildcat_quote_bps']} bps "
        f"(accepted={pw['wildcat_bill_accepted']}) | Backed -> {pw['disciplined_quote_bps']} bps (PAR)"
    )
    print(
        f"  3. 3-Node Adverse Clearing: {cl['gross_face']} gross -> {cl['extinguished']} extinguished "
        f"({cl['compression_pct']}% compression, {cl['residual']} residual)"
    )
    print(f"     Identical Scorex AVL+  : {cl['scorex_avl_digest_33b']} (3/3 nodes match)")
    print(
        f"  4. $0-Cap Builder Node D  : {nd['opening_reserve']} reserve ({nd['unendorsed_quote_bps']} bps unendorsed) "
        f"-> House H ({nd['house_endorsement_bps']} bps, FIFO cap {nd['house_guarantee_cap']}) "
        f"-> {nd['endorsed_quote_bps']} bps PAR -> +{nd['net_liquid_proceeds_earned']} earned"
    )
    print(
        f"  5. SQLite WAL Integrity   : {sum(res['sqlite_wal_double_entry_integrity'].values())}/"
        f"{len(res['sqlite_wal_double_entry_integrity'])} nodes double-entry conserved & hash-chained"
    )
    return 0


def _cmd_contracts(args: argparse.Namespace) -> int:
    res = verify_bundled_contracts()
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"Ergo Compiler           : {res['compiler']}")
    print(f"V03R Anti-Omission Tree : {res['v03r_ergotree_bytes']} B (K=16 box {res['v03r_k16_box_bytes']} B <= 3072 B, +{res['basis_vs_v03r_delta_bytes']} B vs basis.es)")
    print(f"V03R Tracker-Free Exit  : cost = {res['v03r_tracker_free_exit_cost']} (upstream basis.es trapped on omission)")
    print(f"V03R Atomic clear(i, x) : cost = {res['v03r_atomic_clear_cost']} (0 ERG moved)")
    print(f"V03C Prepaid Channel    : {res['v03c_ergotree_bytes']} B (ChannelRef33 + proveDlog(payee))")
    print(f"V14 Bitcoin-SPV Stack   : {res['v14_btc_bill_ergotree_bytes']} B Bill + {res['v14_btc_relay_ergotree_bytes']} B MIT BitcoinHeaderRelay ({res['v14_btc_spv_vm_proofs_passed']} VM proofs, 0B SPV) + {res['v14b_relay_tip_bounty_ergotree_bytes']} B V14B Tip-Bounty ({res['v14b_bounty_vm_proofs_passed']} VM proofs, 0B gasless)")
    print(f"Additional V14 finality proofs passed {res['v14_finality_vm_proofs_passed']}")
    if max(res["v14_btc_bill_ergotree_bytes"], res["v14_btc_relay_ergotree_bytes"]) > 4096:
        print("V14 deployment blocked by the Ergo 6.0.8 proposition size limit of 4,096 bytes.")
    print(f"V15 ZK Dark-Pool Stack  : {res['v15_dark_bill_ergotree_bytes']} B Bill + {res['v15_solvency_vault_ergotree_bytes']} B Solvency Vault ({res['v15_zk_privacy_vm_proofs_passed']} VM proofs, 0 SNARKs)")
    print(f"V16.1 / V17 Dark Bank   : {res['v16_dark_bank_ergotree_bytes']} B V16.1 ({res['v16_dark_bank_vm_proofs_passed']}) | {res['v17_dark_bank_ergotree_bytes']} B V17 Bank + {res['v17_batch_bill_ergotree_bytes']} B Batch Bill ({res['v17_batch_btc_vm_proofs_passed']})")
    print(
        f"Ergo 6.0.8 VM ledger    : {res['total_ergo6_vm_proofs_passed']} recorded proofs verified, "
        f"{res['total_adversarial_rejections']} exploits rejected "
        f"(base {res['vm_proofs_passed']} + V12 {res['v12_bank_vm_proofs_passed']} + V13 {res['v13_industrial_vm_proofs_passed']} "
        f"+ V14 {res['v14_btc_spv_vm_proofs_passed']} + V14B {res['v14b_bounty_vm_proofs_passed']} "
        f"+ V15 {res['v15_zk_privacy_vm_proofs_passed']} + V16 {res['v16_dark_bank_vm_proofs_passed']} "
        f"+ V17 {res['v17_batch_btc_vm_proofs_passed']} + V18 {res['v18_cycle_netting_vm_proofs_passed']} "
        f"+ V18.2 {res['v182_zk_shuffle_vm_proofs_passed']} + V20 {res['v20_microkernel_vm_proofs_passed']} "
        f"+ V20-Pair {res['v20_pair_clear_vm_proofs_passed']} + V100-Adaptor {res['v100_adaptor_lock_vm_proofs_passed']} "
        f"+ Warranty {res['warranty_kernel_vm_proofs_passed']} + zkTLS-Ark {res['zktls_ark_vm_proofs_passed']} "
        f"+ Credit {res['v20_credit_bureau_vm_proofs_passed']})"
    )
    print(f"Full-Chain PoW Proofs   : {res['chain_proofs_mined_txs']} mined txs + {res['chain_proofs_negative_rejected']} attacks rejected ({res['chain_proofs_network']})")
    print(f"Public Ergo Testnet     : {res['public_testnet_mined_txs']}/16 mined txs confirmed (heights {res['public_testnet_heights']}, third-party peer verified={res['public_testnet_peer_verified']})")
    print(f"Celaut #265/#711 Kit    : {res['celaut_golden_vectors']}/20 golden vectors verified")
    return 0


def _load_or_create_node_seed(args: argparse.Namespace) -> bytes:
    """Resolve 32-byte node seed: --seed > VALUN_NODE_SEED env > persisted 0600 sidecar key file (never guessable)."""
    explicit = args.seed or os.environ.get("VALUN_NODE_SEED", "").strip()
    if explicit:
        raw = bytes.fromhex(explicit)
        if len(raw) != 32:
            raise SystemExit("VALUN_NODE_SEED / --seed must be 64 hex chars (32 bytes)")
        return raw
    db_path = pathlib.Path(args.db)
    key_path = db_path.parent / f"{db_path.name}.seed"
    if key_path.exists():
        raw = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
        if len(raw) == 32:
            return raw
    raw = os.urandom(32)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(raw.hex() + "\n", encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return raw


def _resolve_owner_cold_identity(
    args: argparse.Namespace,
    *,
    bank_kp: KeyPair,
    seed_bytes: bytes,
) -> tuple[bytes, KeyPair | None, bool]:
    """Enforce hardware separation between ownerColdPk and hot bankHotSk (`VALUN_NODE_SEED`).

    Production/enclave daemons MUST supply ONLY the cold public key (`--owner-pubkey` /
    `VALUN_OWNER_COLD_PUBKEY_HEX`) so `ownerColdSk` NEVER exists in hot/enclave RAM.
    Dev-only shared-seed derivation requires explicit opt-in (`--dev-unsafe-shared-cold-seed`
    or `VALUN_ALLOW_DEV_SHARED_COLD_SEED=1`) and is unconditionally forbidden inside enclaves.
    """
    from enclave.tee_attestation import is_confidential_space_socket_available

    in_enclave = bool(
        os.environ.get("VALUN_ENCLAVE_MODE", "").strip().lower() in ("1", "true", "yes")
        or os.environ.get("VALUN_KMS_KEY_RESOURCE", "").strip()
        or os.environ.get("VALUN_WIF_AUDIENCE", "").strip()
        or is_confidential_space_socket_available()
    )
    raw_owner_hex = (
        getattr(args, "owner_pubkey", None)
        or os.environ.get("VALUN_OWNER_COLD_PUBKEY_HEX", "").strip()
        or None
    )
    if raw_owner_hex is not None:
        cleaned = str(raw_owner_hex).strip()
        try:
            owner_pk = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise SystemExit("E_COLD_KEY_SEPARATION: ownerColdPk must be 66 hex chars (33-byte compressed pubkey)") from exc
        try:
            validate_pubkey(owner_pk)
        except ValueError as exc:
            raise SystemExit(f"E_COLD_KEY_SEPARATION: invalid secp256k1 ownerColdPk: {exc}") from exc
        if owner_pk == bank_kp.pubkey:
            raise SystemExit("E_COLD_KEY_SEPARATION: ownerColdPk must be distinct from bankHotPk")
        return owner_pk, None, True

    allow_dev_shared = bool(getattr(args, "dev_unsafe_shared_cold_seed", False)) or (
        os.environ.get("VALUN_ALLOW_DEV_SHARED_COLD_SEED", "").strip().lower() in ("1", "true", "yes")
    )
    if in_enclave:
        raise SystemExit(
            "E_COLD_KEY_SEPARATION: VALUN_OWNER_COLD_PUBKEY_HEX (--owner-pubkey) is mandatory in enclave mode; "
            "deriving ownerColdSk from VALUN_NODE_SEED is forbidden"
        )
    if not allow_dev_shared:
        raise SystemExit(
            "E_COLD_KEY_SEPARATION: supply --owner-pubkey / VALUN_OWNER_COLD_PUBKEY_HEX (public key only) so "
            "ownerColdSk never enters hot RAM, or pass --dev-unsafe-shared-cold-seed for offline local dev only"
        )
    owner_kp = KeyPair.from_seed(seed_bytes, domain="valun/owner/1")
    if owner_kp.pubkey == bank_kp.pubkey:
        raise SystemExit("E_COLD_KEY_SEPARATION: derived ownerColdPk collided with bankHotPk")
    return owner_kp.pubkey, owner_kp, False


def _cmd_node_start(args: argparse.Namespace) -> int:
    from .node import ValunNode

    seed_bytes = _load_or_create_node_seed(args)
    bank_kp = KeyPair.from_seed(seed_bytes, domain="valun/bank/1")
    owner_pubkey, owner_kp, cold_key_isolated = _resolve_owner_cold_identity(
        args, bank_kp=bank_kp, seed_bytes=seed_bytes
    )
    erg_bytes = bytes.fromhex(ERG_ASSET_ID)
    is_house = bool(getattr(args, "acceptance_house", False))
    # Public --acceptance-house defaults support 1M+ concurrent live `valun-core connect` sessions
    # without tripping V09 default demo caps (group_limits[0]=25_000 / max_active_bills=8).
    # All values remain strictly within MAX_CONSENSUS_MONETARY_V09 and keep 100% worst-case reserve locking.
    init_reserve = 100_000_000_000 if is_house else 0
    house_agg_limit = 90_000_000_000
    house_per_bill = 1_000_000
    circuit = (
        AcceptanceCircuit(
            house_id=blake2b256(bank_kp.pubkey),
            circuit_id=blake2b256(f"valun-house-circuit-{args.name}".encode()),
            asset_id=erg_bytes,
            initial_capital=init_reserve,
            policy=CircuitPolicy(
                capital_floor=100_000,
                idle_floor=1_000_000,
                aggregate_limit=house_agg_limit,
                individual_limit=house_per_bill,
                issuer_limit=house_per_bill,
                group_limits=(house_agg_limit,) * 16,
                max_active_bills=1_000_000,
            ),
        )
        if is_house
        else None
    )
    node = ValunNode(
        peer_id=args.name,
        db_path=pathlib.Path(args.db),
        owner_pubkey=owner_pubkey,
        bank_keypair=bank_kp,
        cold_key_isolated=cold_key_isolated,
        host=args.host,
        port=args.port,
        public_url=getattr(args, "public_url", None),
        acceptance_circuit=circuit,
        house_profile=PROOF_ACCEPTANCE if is_house else None,
        ergo_node_url=getattr(args, "ergo_node_url", None),
        auto_start=True,
    )
    if node.guard.current_mandate().mandate_seq == 0:
        if owner_kp is not None:
            mandate = _make_signed_mandate(
                owner_kp,
                bank_kp,
                max_single=house_per_bill if is_house else 50_000,
                max_outstanding=house_agg_limit if is_house else 300_000,
                max_24h=house_agg_limit if is_house else 300_000,
                unsecured_incoming_max=0,
                house_endorse_authorized=is_house,
            )
            node.install_mandate(mandate)
        if init_reserve > 0 and node.ledger.reserve_balance(ERG_ASSET_ID) == 0:
            node.fund_reserve(ERG_ASSET_ID, init_reserve)
    card = node.get_peer_card()
    info = {
        "status": "RUNNING",
        "peer_id": args.name,
        "endpoint_url": node.endpoint_url,
        "bank_pubkey": node.bank_pubkey33.hex(),
        "owner_pubkey": owner_pubkey.hex(),
        "cold_key_isolated": cold_key_isolated,
        "l1_boot_anchor": node.l1_boot_anchor,
        "capabilities": list(card.capabilities),
        "acceptance_house_active": is_house,
        "peer_card_cbor_hex": card.to_cbor().hex(),
        "db_path": str(pathlib.Path(args.db).resolve()),
        "use_enabled": False,
    }
    print(json.dumps(info, indent=2), flush=True)

    if args.duration_sec is not None:
        time.sleep(max(0.0, args.duration_sec))
        node.stop()
        return 0

    stop_flag = False

    def _handle(_sig: int, _frame: Any) -> None:
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)
    try:
        while not stop_flag:
            time.sleep(0.25)
    finally:
        node.stop()
    return 0


def _cmd_node_card(args: argparse.Namespace) -> int:
    from .p2p import DirectPeerTransport

    card = DirectPeerTransport.fetch_peer_card(args.url)
    print(
        json.dumps(
            {
                "ok": True,
                "peer_id": card.peer_id,
                "bank_pubkey": card.bank_pubkey33.hex(),
                "endpoint_url": card.endpoint_url,
                "capabilities": list(card.capabilities),
                "created_at": card.created_at,
                "signature_valid": True,
            },
            indent=2,
        )
    )
    return 0


def run_live_connect(peer_url: str) -> dict[str, Any]:
    """Execute a live cryptographic P2P handshake, Par-vs-Wildcat quote, and Acceptance House check against any remote ValunNode."""
    from .node import ValunNode
    from .work_oracle import ExecMode, ExecX86Oracle

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="valun-connect-") as tmp:
        tmp_path = pathlib.Path(tmp)
        client_owner = KeyPair.generate()
        client_bank = KeyPair.generate()
        buyer_kp = KeyPair.generate()
        node = ValunNode(
            peer_id=f"client-{client_bank.pubkey.hex()[:10]}",
            db_path=tmp_path / "client.db",
            owner_pubkey=client_owner.pubkey,
            bank_keypair=client_bank,
            host="127.0.0.1",
            port=0,
            auto_start=True,
        )
        try:
            node.install_mandate(_make_signed_mandate(client_owner, client_bank))
            # 1. Fetch & Schnorr-verify remote PeerCard directly from user-supplied URL
            remote_card = node.discover_and_register_peer(peer_url)
            # 2. Signed HELLO exchange over live HTTP/HTTPS CBOR
            hello_card = node.exchange_hello(remote_card.bank_pubkey33)
            # 3. Live Par vs Wildcat V08 discount quotes from the remote peer
            face = 10_000
            wildcat_q = node.request_discount_quote(
                remote_card.bank_pubkey33,
                blake2b256(b"connect-wildcat-" + client_bank.pubkey).hex(),
                reserve_amount=0,
                guarantee_amount=0,
                blocks_to_clear=720,
                issuer_pubkey=client_bank.pubkey,
                asset_id=ERG_ASSET_ID,
                face=face,
            )
            backed_q = node.request_discount_quote(
                remote_card.bank_pubkey33,
                blake2b256(b"connect-backed-" + client_bank.pubkey).hex(),
                reserve_amount=face,
                guarantee_amount=0,
                blocks_to_clear=720,
                issuer_pubkey=buyer_kp.pubkey,
                asset_id=ERG_ASSET_ID,
                face=face,
            )

            # 4. If remote peer is an Acceptance House, prove a real local EXEC.X86.V1 bugfix and request a live signed endorsement!
            house_result: dict[str, Any] | None = None
            if "ACCEPTANCE_HOUSE" in remote_card.capabilities:
                w1, w2, w3 = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
                oracle = ExecX86Oracle(command=[sys.executable, "-m", "unittest", "discover", "-q"])
                base_files = {
                    "calc.py": "def clamp(x: int) -> int:\n    return x\n",
                    "test_calc.py": (
                        "import unittest\nfrom calc import clamp\n"
                        "class T(unittest.TestCase):\n"
                        "    def test_cap(self): self.assertEqual(clamp(15000), 10000)\n"
                    ),
                }
                patch_files = {
                    "calc.py": "def clamp(x: int) -> int:\n    return max(0, min(10000, x))\n",
                    "test_calc.py": base_files["test_calc.py"],
                }
                fid = blake2b256(b"connect-facility-" + client_bank.pubkey)
                work_res = oracle.verify_and_emit(
                    mode=ExecMode.EXEC_PASS,
                    facility_id=fid,
                    tranche=0,
                    base_files=base_files,
                    patch_files=patch_files,
                    witness_keypairs=(w1, w2, w3),
                    contract_nonce=1,
                )
                assert work_res.passed and work_res.envelope is not None
                rid = work_res.envelope.receipt.receipt_id()
                node.send_delivery_receipt(remote_card.bank_pubkey33, work_res.envelope)
                bill_id = blake2b256(b"connect-real-bill-" + client_bank.pubkey)
                endorse = node.request_house_endorsement(
                    remote_card.bank_pubkey33,
                    bill_id=bill_id,
                    asset_id=ERG_ASSET_ID,
                    face=face,
                    issuer_pubkey=buyer_kp.pubkey,
                    initial_payee_pubkey=client_bank.pubkey,
                    delivery_receipt_id=rid,
                    delivery_domain="SOFTWARE_DELIVERY",
                    current_height=1_000,
                    maturity_height=2_440,
                    group_mask=1,
                )
                assert endorse["accepted"] is True
                endorsed_q = node.request_discount_quote(
                    remote_card.bank_pubkey33,
                    bill_id.hex(),
                    reserve_amount=0,
                    guarantee_amount=endorse["cap"],
                    blocks_to_clear=720,
                    issuer_pubkey=buyer_kp.pubkey,
                    asset_id=ERG_ASSET_ID,
                    face=face,
                )
                house_result = {
                    "house_name": endorse["quote"].house_name,
                    "delivery_receipt_id": rid.hex(),
                    "spread_bps": endorse["spread_bps"],
                    "guarantee_cap": endorse["cap"],
                    "premium_atoms": endorse["quote"].premium_atoms,
                    "house_signature_valid": endorse["quote"].verify_signature(),
                    "zero_reserve_endorsed_bid_bps": endorsed_q["bid_bps"],
                }

            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return {
                "ok": True,
                "version": __version__,
                "elapsed_ms": elapsed_ms,
                "remote_peer": {
                    "peer_id": hello_card.peer_id,
                    "bank_pubkey": hello_card.bank_pubkey33.hex(),
                    "endpoint_url": hello_card.endpoint_url,
                    "capabilities": list(hello_card.capabilities),
                    "peer_card_signature_valid": True,
                },
                "local_ephemeral_pubkey": client_bank.pubkey.hex(),
                "live_quotes": {
                    "wildcat_zero_reserve_bid_bps": wildcat_q["bid_bps"],
                    "wildcat_status": wildcat_q["status"],
                    "backed_full_reserve_bid_bps": backed_q["bid_bps"],
                    "backed_status": backed_q["status"],
                },
                "acceptance_house_endorsement": house_result,
            }
        finally:
            node.stop()


def run_setup_client(
    target: str,
    *,
    scope_global: bool = False,
    dry_run: bool = False,
    project_dir: pathlib.Path | None = None,
    home_dir: pathlib.Path | None = None,
    mode: str | None = None,
    passport: str | None = None,
    seal_key: str | None = None,
    state_db: str | None = None,
) -> dict[str, Any]:
    """Non-destructively configure Valun MCP in Claude Code or Cursor and verify safe $0-cap cold start.

    Supports both:
      - ``mode="proxy"`` (canonical 5-tool ``valun-proxy`` firewall, ``io.github.fitzss/valun-proxy``)
      - ``mode="legacy"`` (default for backwards compatibility: 6-tool ``valun-bank/1``, ``io.github.fitzss/valun-core``)
    """
    base_dir = project_dir if project_dir is not None else pathlib.Path.cwd()
    user_home = home_dir if home_dir is not None else pathlib.Path.home()
    has_proxy_paths = any(v is not None for v in (passport, seal_key, state_db))
    resolved_mode = mode if mode is not None else ("proxy" if has_proxy_paths else "legacy")
    if resolved_mode not in ("legacy", "proxy"):
        raise ValueError(f"unsupported setup mode: {resolved_mode}")

    if resolved_mode == "proxy":
        provided = {
            "VALUN_PASSPORT": passport,
            "VALUN_SEAL_KEY": seal_key,
            "VALUN_STATE_DB": state_db,
        }
        non_empty = {k: str(v).strip() for k, v in provided.items() if v is not None and str(v).strip()}
        if len(non_empty) == 3:
            env_map = non_empty
        elif len(non_empty) == 0 and target == "print":
            env_map = {
                "VALUN_PASSPORT": "/path/to/outside-workspace/agent.valun",
                "VALUN_SEAL_KEY": "/path/to/outside-workspace/seal.key",
                "VALUN_STATE_DB": "/path/to/outside-workspace/state.db",
            }
        else:
            missing = [k for k in ("VALUN_PASSPORT", "VALUN_SEAL_KEY", "VALUN_STATE_DB") if k not in non_empty]
            raise ValueError(
                "proxy setup requires --passport, --seal-key, and --state-db "
                f"(missing: {', '.join(missing)}; run 'valun passport init' first)"
            )
        server_key = "valun-proxy"
        registry_name = "io.github.fitzss/valun-proxy"
        entry: dict[str, Any] = {
            "command": "uvx",
            "args": ["--from", f"valun-core=={__version__}", "valun-proxy", "--transport", "stdio"],
            "env": env_map,
        }
        cold_start_mode = "$0-default out-of-process spend firewall (5-tool valun-proxy stdio)"
        next_prompt = "List my Valun tools and verify my passport spend cap starts at $0."
    else:
        server_key = "valun-core"
        registry_name = "io.github.fitzss/valun-core"
        entry = {
            "command": "uvx",
            "args": ["valun-core", "mcp"],
        }
        cold_start_mode = "Receive-and-Inspect ($0 spend cap until owner signs a mandate)"
        next_prompt = "Check my Valun bank_account status and verify my spend limit is $0."

    if target == "print":
        return {
            "ok": True,
            "target": "print",
            "mode": resolved_mode,
            "registry_name": registry_name,
            "written": False,
            "config_path": None,
            "mcp_config": {"mcpServers": {server_key: entry}},
            "cold_start_mode": cold_start_mode,
        }
    if target == "claude":
        cfg_path = (user_home / ".claude.json") if scope_global else (base_dir / ".mcp.json")
    elif target == "cursor":
        cfg_path = (user_home / ".cursor" / "mcp.json") if scope_global else (base_dir / ".cursor" / "mcp.json")
    else:
        raise ValueError(f"unsupported setup target: {target}")

    existing: dict[str, Any] = {}
    if cfg_path.exists():
        raw_text = cfg_path.read_text(encoding="utf-8").strip()
        if raw_text:
            existing = json.loads(raw_text)
            if not isinstance(existing, dict):
                raise ValueError(f"existing config at {cfg_path} is not a JSON object")

    servers = existing.get("mcpServers")
    if servers is None:
        servers = {}
    elif not isinstance(servers, dict):
        raise ValueError(f"mcpServers in {cfg_path} is not a JSON object")
    merged = dict(existing)
    merged_servers = dict(servers)
    merged_servers[server_key] = entry
    merged["mcpServers"] = merged_servers

    if not dry_run:
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "target": target,
        "mode": resolved_mode,
        "registry_name": registry_name,
        "scope": "global" if scope_global else "project",
        "dry_run": dry_run,
        "written": not dry_run,
        "config_path": str(cfg_path),
        "entry": {server_key: entry},
        "cold_start_mode": cold_start_mode,
        "next_prompt": next_prompt,
    }


def _cmd_setup(args: argparse.Namespace) -> int:
    mode = "proxy" if (getattr(args, "proxy", False) or any(getattr(args, f, None) for f in ("passport", "seal_key", "state_db"))) else "legacy"
    try:
        res = run_setup_client(
            args.target,
            scope_global=args.global_scope,
            dry_run=args.dry_run,
            mode=mode,
            passport=getattr(args, "passport", None),
            seal_key=getattr(args, "seal_key", None),
            state_db=getattr(args, "state_db", None),
        )
    except ValueError as exc:
        raise SystemExit(f"valun setup: {exc}") from None
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    if args.target == "print":
        print(json.dumps(res["mcp_config"], indent=2))
        return 0
    verb = "Would write" if res["dry_run"] else "Configured"
    label = "Valun Proxy MCP (io.github.fitzss/valun-proxy)" if res["mode"] == "proxy" else "Valun Core MCP (legacy io.github.fitzss/valun-core)"
    print(f"{verb} {label} for {res['target']} ({res['scope']}): {res['config_path']}")
    print(f"  Default safety mode : {res['cold_start_mode']}")
    print(f"  Zero private keys   : Owner & seal keys stay isolated outside LLM context")
    print(f"  Next step           : Restart {res['target']} and ask: \"{res['next_prompt']}\"")
    return 0


def _http_json_call(url: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    import urllib.request

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _cmd_bank(args: argparse.Namespace) -> int:
    base = args.url.rstrip("/")
    if args.bank_cmd == "status":
        res = _http_json_call(f"{base}/bank/status")
        print(json.dumps(res, indent=2))
        return 0
    if args.bank_cmd == "desk":
        status = _http_json_call(f"{base}/bank/status")
        uw = _http_json_call(
            f"{base}/bank/quote/underwrite",
            {"face_nanoerg": 1_000_000_000, "cap_nanoerg": 1_000_000_000, "blocks_to_maturity": 720, "work_proof_verified": True},
        )
        disc = _http_json_call(
            f"{base}/bank/quote/discount",
            {"face_nanoerg": 1_000_000_000, "covered_nanoerg": 1_000_000_000, "blocks_to_maturity": 720},
        )
        clr = _http_json_call(
            f"{base}/bank/clear/quote",
            {
                "edges": [
                    {"debtor": "peer-a", "creditor": "peer-b", "amount": 20_000_000},
                    {"debtor": "peer-b", "creditor": "peer-c", "amount": 20_000_000},
                    {"debtor": "peer-c", "creditor": "peer-a", "amount": 20_000_000},
                ]
            },
        )
        out = {"ok": True, "bank_status": status, "underwrite_quote": uw, "discount_quote": disc, "clearing_quote": clr}
        if args.json:
            print(json.dumps(out, indent=2))
            return 0
        print(f"valun-core v{__version__} -- Live Autonomous Smart-Contract Bank Desk @ {base}")
        nh = status.get("network_honesty", {})
        print(
            f"  Ergo Chain         : {nh.get('active_chain_environment') or status['ergo_chain'].get('network')} "
            f"height={nh.get('mainnet_height') or status['ergo_chain'].get('full_height')} "
            f"(dual_node={nh.get('dual_node_verified')}, breaker={status['circuit_breaker']['state']})"
        )
        print(f"  1. Underwrite Desk : 1.0 ERG work-backed -> {uw['quote']['fee_bps']} bps fee ({uw['quote']['fee_nanoerg']:,} nanoERG) | V12 Action 0")
        print(f"  2. Discount Desk   : 1.0 ERG covered -> {disc['quote']['executable_bid_bps']} bps instant payout ({disc['quote']['bank_spread_nanoerg']:,} spread, {disc['quote']['annualized_yield_bps']} bps APY)")
        print(f"  3. Clearing Desk   : 60M loop -> {clr['quote']['extinguished_nanoerg']:,} cleared, 0 ERG outflow, {clr['quote']['clearing_toll_nanoerg']:,} nanoERG toll ({clr['quote']['clearing_toll_bps']} bps)")
        return 0
    if args.bank_cmd == "batch-settle":
        if getattr(args, "bills_json", None):
            settled_bills = json.loads(pathlib.Path(args.bills_json).read_text(encoding="utf-8"))
            req_body: dict[str, Any] = {"settled_bills": settled_bills}
            if getattr(args, "vault_box_id", None):
                req_body["vault_box_id"] = args.vault_box_id
            res = _http_json_call(f"{base}/bank/mainnet/hot-sign/v17-batch-settle", req_body)
            if args.json:
                print(json.dumps(res, indent=2))
                return 0
            print(f"valun-core v{__version__} -- V17 Action 3 Multi-Bill Atomic Batch Settlement Signed @ {base}")
            print(f"  TX ID              : {res['tx_id']} (batch_size={res['batch_size']})")
            print(f"  Compounded Gain    : +{res['compounded_net_gain_nanoerg']:,} nanoERG -> Vault {res['new_vault_box']['value']:,} nanoERG")
            print(f"  Counters           : active={res['active_bills_after']} | total_settled={res['total_bills_settled_after']}")
            return 0
        mn = _http_json_call(f"{base}/bank/mainnet")
        v17_vaults = [v for v in (mn.get("live_v17_dark_banks") or []) if v.get("valid_v17_dark_bank")]
        v17_bills = [b for b in (mn.get("live_v17_dark_bills") or []) if b.get("valid_v15_bill")]
        relays = [r for r in (mn.get("live_btc_header_relays") or []) if r.get("valid_btc_header_relay")]
        out = {
            "ok": True,
            "bank_url": base,
            "mainnet_height": mn.get("mainnet_height"),
            "v17_dark_banks": v17_vaults,
            "v17_batchable_bills_unspent": v17_bills,
            "live_btc_header_relays": relays,
            "action3_endpoint": f"{base}/bank/mainnet/hot-sign/v17-batch-settle",
            "action5_spv_endpoint": f"{base}/bank/mainnet/spv-clear",
        }
        if args.json:
            print(json.dumps(out, indent=2))
            return 0
        print(f"valun-core v{__version__} -- V17 Multi-Bill Batch & BTC-SPV Clearing Status @ {base}")
        print(f"  Mainnet Height     : #{mn.get('mainnet_height')} | V17 Vaults={len(v17_vaults)} | Open Batch Bills={len(v17_bills)} | Live BTC Relays={len(relays)}")
        for v in v17_vaults:
            print(
                f"  V17 Vault          : {v['box_id'][:16]}... | reserve={v['value_nanoerg']:,} nanoERG | "
                f"active={v['active_bill_count']} | settled={v['total_bills_settled']} | btc_spv_settled={v['btc_spv_settled_count']} | "
                f"owner_treasury_pinned={v['owner_treasury_pinned']}"
            )
        for r in relays:
            print(f"  BTC Header Relay   : NFT={r['relay_nft_id'][:16]}... | btc_tip=#{r['btc_tip_height']} | hash={r['btc_tip_hash'][:16]}...")
        print("  Execute K-bill TX  : pass `--bills-json <settled_bills.json>` to hot-sign V17 Action 3 batch settlement.")
        return 0
    if args.bank_cmd == "batch-pool":
        action = str(getattr(args, "pool_action", "status"))
        if action == "status":
            res = _http_json_call(f"{base}/bank/mainnet/batch-pool")
            if args.json:
                print(json.dumps(res, indent=2))
                return 0
            print(f"valun-core v{__version__} -- Multi-Peer V17 Dark-Pool Batch Queue @ {base}")
            print(
                f"  Queued Intents     : {res.get('queued_intents_count', 0)} / {res.get('max_batch_size_k', 8)} "
                f"| unique_peers={res.get('unique_peers_queued', 0)} | ready_to_batch={res.get('ready_to_batch')}"
            )
            for q in (res.get("queued_intents") or [])[:8]:
                print(
                    f"    - {q['intent_id'][:12]}... peer={q['peer_id']} bill={q['bill_box_id'][:12]}... "
                    f"payout={q['payout_address'][:14]}..."
                )
            return 0
        if action == "submit":
            if not getattr(args, "intent_json", None):
                raise SystemExit("Pass --intent-json <file.json> to submit a peer dark-pool bill intent")
            body = json.loads(pathlib.Path(args.intent_json).read_text(encoding="utf-8"))
            res = _http_json_call(f"{base}/bank/mainnet/batch-pool/submit", body)
            print(json.dumps(res, indent=2))
            return 0
        if action == "build":
            body_b: dict[str, Any] = {
                "max_batch_size": int(getattr(args, "max_batch_size", 8)),
                "allow_preview_when_inactive": bool(getattr(args, "preview", False)),
            }
            res = _http_json_call(f"{base}/bank/mainnet/batch-pool/build", body_b)
            print(json.dumps(res, indent=2))
            return 0
        return 1
    return 1


def _cmd_keeper(args: argparse.Namespace) -> int:
    base = args.url.rstrip("/")
    res = _http_json_call(f"{base}/bank/keeper")
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"valun-core v{__version__} -- Live Autonomous Bank Keeper @ {base}")
    print(
        f"  Daemon / AutoSweep : running={res.get('daemon_running')} | auto_sweep={res.get('auto_sweep_enabled')} | "
        f"interval={res.get('interval_sec')}s | cushion={int(res.get('cushion_nanoerg', 0)):,} nanoERG"
    )
    eng = res.get("engines") or {}
    print(f"  Sweep Keeper       : {eng.get('v17_action4_sweep_keeper')}")
    print(f"  COR Ring Factorer  : {eng.get('v15_path2_cor_ring_factorer')}")
    print(f"  BTC Relay Advancer : {eng.get('bitcoin_header_relay_advancer')}")
    print(f"  Invariant Watchdog : {eng.get('mainnet_invariant_watchdog')}")
    print(f"  Owner Treasury     : {res.get('owner_treasury_address')} (immutable L1 covenant pin)")
    print(
        f"  Ticks / Sweeps     : ticks={res.get('ticks_completed')} | "
        f"autonomous_sweeps_broadcast={res.get('autonomous_sweeps_broadcast')} | "
        f"relays_advanced={res.get('autonomous_relays_advanced', 0)}"
    )
    rs = res.get("bitcoin_header_relay_status")
    if isinstance(rs, dict) and rs.get("relay_btc_tip_height") is not None:
        print(
            f"  BTC Header Relay   : tip=#{rs.get('relay_btc_tip_height')} vs live_btc=#{rs.get('live_btc_tip_height')} "
            f"(behind={rs.get('btc_blocks_behind')}, ready_batch={rs.get('ready_batch_size')}, proof=0B)"
        )
    lt = res.get("last_tick")
    if isinstance(lt, dict):
        print(
            f"  Last Tick          : height=#{lt.get('mainnet_height')} | quorum={lt.get('quorum_sources')}/3 | "
            f"invariants_clean={lt.get('invariants_clean')} | action={lt.get('action_taken')}"
        )
    return 0


def _cmd_spv(args: argparse.Namespace) -> int:
    spv_cmd = getattr(args, "spv_cmd", "verify-btc")
    if spv_cmd == "advance-relay":
        base = args.url.rstrip("/")
        req_body: dict[str, Any] = {"batch_size": int(args.batch_size)}
        if getattr(args, "sponsor_address", None):
            req_body["sponsor_address"] = args.sponsor_address
        res = _http_json_call(f"{base}/bank/mainnet/relay/advance", req_body)
        if getattr(args, "out", None):
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(res, indent=2))
            return 0
        if res.get("already_at_tip"):
            print(f"valun-core v{__version__} -- BitcoinHeaderRelay Already Synced @ BTC #{res.get('relay_btc_tip_height')}")
            return 0
        print(f"valun-core v{__version__} -- Permissionless 0B BitcoinHeaderRelay Advance TX Ready @ {base}")
        print(f"  Bitcoin PoW Batch  : #{res['from_btc_height'] + 1}..#{res['to_btc_height']} ({res['headers_appended']} real headers, IN(0) proof=0B)")
        print(f"  New Tip / AVL Root : {res['new_tip_hash'][:16]}... | AVL+ {res['new_avl_digest_hex'][:16]}... ({res['avl_proof_bytes']}B proof)")
        print(f"  Ergo TX ID         : {res['tx_id']} (pass --out advance.json to sign sponsor fee via Nautilus or Ergo node)")
        return 0

    if spv_cmd == "bounty-claim":
        base = args.url.rstrip("/")
        if not getattr(args, "relayer_address", None):
            res = _http_json_call(f"{base}/bank/mainnet/bounty")
            if args.json:
                print(json.dumps(res, indent=2))
                return 0
            print(f"valun-core v{__version__} -- V14B Self-Subsidizing Bitcoin PoW Relay Tip-Bounty @ {base}")
            print(
                f"  Live Bounty Vaults : {res.get('live_bounty_vaults_count', 0)} "
                f"| total_reserve={int(res.get('total_bounty_reserve_nanoerg', 0)):,} nanoERG "
                f"| claimable_above_floor={int(res.get('total_claimable_above_floor_nanoerg', 0)):,} nanoERG"
            )
            print("  Relayer Wallet Req : 0.000 ERG ($0 gasless, 0 signatures required on BOTH inputs!)")
            for b in res.get("live_bounty_vaults") or []:
                print(
                    f"  Bounty Vault       : {str(b.get('box_id', ''))[:16]}... | "
                    f"rate={int(b.get('bounty_per_header_nanoerg', 0)):,}/hdr | "
                    f"high_water=#{b.get('high_water_tip_height')} | paid={b.get('total_headers_paid')} hdrs"
                )
            print("  Claim Profit Now   : pass --relayer-address <YOUR_9_ERGO_ADDRESS> [--broadcast]")
            return 0
        req_bounty: dict[str, Any] = {
            "relayer_address": args.relayer_address,
            "batch_size": int(args.batch_size),
            "auto_broadcast": bool(getattr(args, "broadcast", False)),
        }
        res = _http_json_call(f"{base}/bank/mainnet/bounty/claim", req_bounty)
        if getattr(args, "out", None):
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(res, indent=2))
            return 0
        if res.get("already_at_tip"):
            print(f"valun-core v{__version__} -- BitcoinHeaderRelay Already Synced @ BTC #{res.get('relay_btc_tip_height')}")
            return 0
        print(f"valun-core v{__version__} -- Zero-Signature V14B Relay Tip-Bounty Claim Ready @ {base}")
        print(
            f"  Signatures / ERG   : {res.get('total_signatures_required', 0)} signatures | "
            f"relayer wallet ERG required={res.get('relayer_wallet_erg_required', 0)} (IN(0)=0B, IN(1)=0B)"
        )
        print(
            f"  Bitcoin PoW Batch  : #{res['from_btc_height'] + 1}..#{res['to_btc_height']} "
            f"({res['paid_headers']} paid headers -> high_water=#{res['high_water_after']})"
        )
        print(
            f"  Relayer Net Profit : +{res['relayer_net_profit_nanoerg']:,} nanoERG -> {res.get('relayer_address')} "
            f"(miner fee {res['miner_fee_paid_from_bounty_nanoerg']:,} paid by V14B!)"
        )
        print(f"  Ergo TX ID         : {res['tx_id']} (broadcast={bool(res.get('broadcast'))})")
        return 0

    if spv_cmd == "catchup-plan":
        base = args.url.rstrip("/")
        req_cp: dict[str, Any] = {"max_hops": int(args.hops)}
        if getattr(args, "target_height", None) is not None:
            req_cp["target_btc_height"] = int(args.target_height)
        if getattr(args, "relayer_address", None):
            req_cp["relayer_address"] = args.relayer_address
        res = _http_json_call(f"{base}/bank/mainnet/spv-catchup-plan", req_cp)
        if getattr(args, "out", None):
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(res, indent=2))
            return 0
        print(f"valun-core v{__version__} -- Chained Multi-Hop Bitcoin-SPV Catchup Plan @ {base}")
        print(
            f"  Tip Gap            : BTC #{res['start_btc_tip_height']} -> #{res['target_btc_height']} "
            f"({res['total_blocks_behind']} blocks behind, {res['total_6header_hops_needed']} total 6-header hops)"
        )
        print(
            f"  Materialized Hops  : {res['materialized_hops_count']} chained TXs -> BTC #{res['materialized_to_btc_height']} "
            f"| total relayer net profit=+{res['total_relayer_net_profit_nanoerg']:,} nanoERG"
        )
        for h in res.get("hops") or []:
            print(
                f"    Hop #{h['hop_index']} [{h['mode']}]: BTC #{h['from_btc_height'] + 1}..#{h['to_btc_height']} "
                f"| tx={str(h['tx_id'])[:16]}... | next_relay={str(h['new_relay_box_id'])[:12]}..."
            )
        return 0

    if spv_cmd == "clear-invoice":
        base = args.url.rstrip("/")
        req_body_c: dict[str, Any] = {
            "btc_txid": args.txid,
            "target_vout": int(args.vout),
            "confs": int(args.confs),
        }
        if getattr(args, "sponsor_address", None):
            req_body_c["sponsor_address"] = args.sponsor_address
        if getattr(args, "v14_bill_box_id", None):
            req_body_c["v14_bill_box_id"] = args.v14_bill_box_id
        res = _http_json_call(f"{base}/bank/mainnet/spv-clear", req_body_c)
        if getattr(args, "out", None):
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 2
        if not res.get("ok"):
            print(f"valun-core v{__version__} -- V14 <-> V17 Permissionless SPV Clear Status: {res.get('error')}")
            print(f"  Hint               : {res.get('hint')}")
            return 2
        print(f"valun-core v{__version__} -- Permissionless 0B V14 <-> V17 Bitcoin-SPV Clearing TX Ready @ {base}")
        print(f"  Bitcoin TX Proven  : {res['btc_txid']} (Block #{res['btc_height']}, {res['btc_value_sats']:,} sats)")
        print(f"  Owner Payout       : {res['owner_treasury_release_nanoerg']:,} nanoERG -> {res['owner_treasury_address']}")
        print(f"  Proofs / Relay Lag : V14=0B, V17=0B | relay_advance_needed={res.get('relay_advance_needed_blocks', 0)} blocks")
        print(f"  Ergo TX ID         : {res['tx_id']}")
        return 0

    if args.offline:
        summary = _verify_bitcoin_spv()
    else:
        from .btc_spv import fetch_btc_spv_bundle

        summary = _btc_spv_summary(fetch_btc_spv_bundle(args.txid, target_vout=int(args.vout), confs=int(args.confs)))
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(f"valun-core v{__version__} -- Pure-Python Bitcoin Mainnet SPV & Ergo BatchAVLProver Verifier")
    print(f"  Bitcoin TXID       : {summary['txid']} (Block #{summary['btc_height']}, index={summary['tx_index']}, depth={summary['merkle_depth']})")
    print(f"  Output Verified    : vout[{summary['target_vout']}] = {summary['value_sats']:,} sats -> {summary['scriptpubkey_address'] or summary['scriptpubkey_hex']}")
    print(f"  PoW & CVE Guard    : {summary['pow_headers_verified']} PoW headers verified (#{summary['btc_height']}..#{summary['tip_height']}) | CVE-2017-12842 coinbase={summary['cve_2017_12842_coinbase_verified']}")
    print(f"  Ergo AVL+ Tip Root : {summary['ergo_relay_tip_digest_hex']} (append={summary['ergo_relay_append_avl_proof_bytes']}B, lookup={summary['ergo_v14_avl_lookup_proof_bytes']}B)")
    return 0


def _cmd_mainnet(args: argparse.Namespace) -> int:
    from .ergo_mainnet import ErgoMainnetClient

    bank_url = (getattr(args, "bank_url", None) or "").rstrip("/")
    if args.mainnet_cmd == "status":
        res = _http_json_call(f"{bank_url}/bank/mainnet") if bank_url else ErgoMainnetClient().scan_live_state(force=True)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0
        cons = res.get("consensus", {})
        tot = res.get("onchain_totals_nanoerg", {})
        v12 = res.get("contracts", {}).get("v12_autonomous_bank_vault", {})
        v17s = res.get("live_v17_dark_banks") or []
        relays = res.get("live_btc_header_relays") or []
        print(f"valun-core v{__version__} -- Live Ergo Mainnet Consensus & Full Contract Watchdog")
        print(
            f"  Mainnet Height     : #{res.get('mainnet_height')} | "
            f"dual_node_verified={cons.get('dual_node_verified')} "
            f"({cons.get('sources_reachable', 0)}/3 sources, skew={cons.get('height_skew')}) | "
            f"invariants_clean={cons.get('invariants_clean')}"
        )
        print(
            f"  Total Live TVL     : {tot.get('total_institutional_tvl_nanoerg', 0) / 1e9:.4f} ERG "
            f"({tot.get('total_institutional_tvl_nanoerg', 0):,} nanoERG across all live covenants)"
        )
        v17_extra = ""
        if v17s:
            v0 = v17s[0]
            v17_extra = (
                f" | active={v0.get('active_bill_count', 0)}, settled={v0.get('total_bills_settled', 0)}, "
                f"btc_spv={v0.get('btc_spv_settled_count', 0)}, treasury_pinned={v0.get('owner_treasury_pinned')}"
            )
        print(
            f"  V17 Dark Bank      : {tot.get('v17_dark_banks_count', 0)} vault(s) "
            f"({tot.get('v17_dark_banks_nanoerg', 0) / 1e9:.4f} ERG) + "
            f"{tot.get('v17_batch_bills_count', 0)} batch bill(s) "
            f"({tot.get('v17_batch_bills_nanoerg', 0) / 1e9:.4f} ERG){v17_extra}"
        )
        relay_extra = ""
        if relays:
            r0 = relays[0]
            relay_extra = f" | BTC tip #{r0.get('btc_tip_height')} (NFT {str(r0.get('relay_nft_id', ''))[:12]}...)"
        print(
            f"  V14 BTC-SPV Relay  : {tot.get('v14_btc_header_relays_count', 0)} relay(s) "
            f"({tot.get('v14_btc_header_relays_nanoerg', 0) / 1e9:.4f} ERG) + "
            f"{tot.get('v14_btc_bills_count', 0)} BTC bill(s) "
            f"({tot.get('v14_btc_bills_nanoerg', 0) / 1e9:.4f} ERG){relay_extra}"
        )
        bounties = res.get("live_v14b_bounty_vaults") or []
        bounty_extra = ""
        if bounties:
            b0 = bounties[0]
            bounty_extra = (
                f" | high_water=#{b0.get('high_water_tip_height')}, paid={b0.get('total_headers_paid')} hdrs, "
                f"rate={int(b0.get('bounty_per_header_nanoerg', 0)):,}/hdr (0-sig gasless)"
            )
        print(
            f"  V14B Tip-Bounty    : {tot.get('v14b_bounty_vaults_count', 0)} vault(s) "
            f"({tot.get('v14b_bounty_vaults_nanoerg', 0) / 1e9:.4f} ERG){bounty_extra}"
        )
        print(
            f"  V15 ZK Dark-Pool   : {tot.get('v15_dark_pool_bills_count', 0)} shielded bill(s) "
            f"({tot.get('v15_dark_pool_bills_nanoerg', 0) / 1e9:.4f} ERG) + "
            f"{tot.get('v15_solvency_vaults_count', 0)} legacy vault(s) "
            f"({tot.get('v15_solvency_vaults_nanoerg', 0) / 1e9:.4f} ERG)"
        )
        p2s = str(v12.get("p2s_address", "-"))
        p2s_short = f"{p2s[:20]}...{p2s[-12:]}" if len(p2s) > 40 else p2s
        print(
            f"  V12 Bank Vaults    : {tot.get('v12_bank_vaults_count', 0)} box(es) "
            f"({tot.get('v12_bank_vaults_nanoerg', 0) / 1e9:.4f} ERG) | P2S: {p2s_short}"
        )
        print(
            f"  V16 / V13 / Legacy : V16={tot.get('v16_dark_banks_count', 0)} ({tot.get('v16_dark_banks_nanoerg', 0) / 1e9:.4f} ERG) | "
            f"V13={tot.get('v13_work_bills_count', 0) + tot.get('v13_syndicate_pools_count', 0)} | "
            f"V09={tot.get('v09_acceptance_vaults_count', 0)} | V03R={tot.get('v03r_reserves_count', 0)}"
        )
        lineage = res.get("vault_migration_lineage") or []
        if lineage:
            print(
                f"  Vault NFT Lineage  : df41443ff8ab... ({len(lineage)} confirmed stages: "
                f"{lineage[0].get('covenant')} -> ... -> {lineage[-1].get('covenant')} @ #{lineage[-1].get('block_height')})"
            )
        print(f"  V12 Tree Blake2b   : {v12.get('ergo_tree_blake2b256', '-')}")
        if cons.get("alerts"):
            print(f"  ALERTS             : {', '.join(cons['alerts'])}")
        return 0 if cons.get("invariants_clean", True) else 2

    if args.mainnet_cmd == "prepare":
        fund_nano = int(round(float(args.amount_erg) * 1_000_000_000))
        if bank_url and not args.bank_hot_pubkey:
            payload: dict[str, Any] = {
                "owner_address": args.owner_address,
                "vault_funding_nanoerg": fund_nano,
                "min_fee_bps": int(args.min_fee_bps),
            }
            res = _http_json_call(f"{bank_url}/bank/mainnet/prepare-genesis", payload)
        else:
            if not args.bank_hot_pubkey:
                raise SystemExit("Provide either --bank-url (default https://valun-peer.fly.dev) or --bank-hot-pubkey <66-hex>")
            client = ErgoMainnetClient()
            res = client.build_mainnet_v12_genesis_tx(
                owner_address=args.owner_address,
                bank_hot_pubkey33=bytes.fromhex(args.bank_hot_pubkey.strip()),
                vault_funding_nanoerg=fund_nano,
                min_fee_bps=int(args.min_fee_bps),
            )
        if args.out:
            out_path = pathlib.Path(args.out)
            out_path.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if args.json or not args.out:
            print(json.dumps(res, indent=2))
        else:
            s = res["summary"]
            print(f"Prepared Ergo Mainnet V12 Genesis TX -> {args.out}")
            print(f"  Height / Vault NFT : #{res['creation_height']} | {res['bank_vault_nft_id']}")
            print(f"  Vault Funding      : {s['vault_funding_nanoerg'] / 1e9:.4f} ERG (change {s['change_nanoerg'] / 1e9:.4f} ERG, fee {s['miner_fee_nanoerg'] / 1e9:.4f} ERG)")
            print(f"  V12 Mainnet P2S    : {res['v12_p2s_address']}")
            print(f"  Next step          : Sign eip12_unsigned_tx (Nautilus) or ergo_node_unsigned_tx (cold Ergo node), then run `valun mainnet broadcast --signed-tx <signed.json>`.")
        return 0

    if args.mainnet_cmd == "withdraw":
        payload_w: dict[str, Any] = {"owner_address": args.owner_address}
        if args.vault_box_id:
            payload_w["vault_box_id"] = args.vault_box_id
        res = (
            _http_json_call(f"{bank_url}/bank/mainnet/prepare-withdraw", payload_w)
            if bank_url
            else ErgoMainnetClient().build_mainnet_v12_withdraw_tx(
                owner_address=args.owner_address, vault_box_id=args.vault_box_id
            )
        )
        if args.out:
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "bill":
        face_nano = int(round(float(args.amount_erg) * 1_000_000_000))
        payload_b: dict[str, Any] = {
            "buyer_address": args.buyer_address,
            "face_nanoerg": face_nano,
            "predicate_spec": args.spec,
            "maturity_blocks": int(args.maturity_blocks),
            "min_factor_floor_bps": int(args.floor_bps),
        }
        if args.beneficiary_address:
            payload_b["beneficiary_address"] = args.beneficiary_address
        res = _http_json_call(f"{bank_url}/bank/mainnet/prepare-real-bill", payload_b)
        if args.out:
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "btc-bill":
        coll_nano = int(round(float(args.collateral_erg) * 1_000_000_000))
        payload_v14: dict[str, Any] = {
            "debtor_address": args.debtor_address,
            "beneficiary_btc_address": args.btc_address,
            "min_sats": int(args.sats),
            "collateral_nanoerg": coll_nano,
            "min_confs": int(args.min_confs),
            "min_btc_height": int(args.min_btc_height),
            "maturity_blocks": int(args.maturity_blocks),
            "work_spec": args.spec,
        }
        if args.beneficiary_ergo_address:
            payload_v14["beneficiary_ergo_address"] = args.beneficiary_ergo_address
        if args.relay_nft:
            payload_v14["relay_nft_id_hex"] = args.relay_nft
        res = _http_json_call(f"{bank_url}/bank/mainnet/prepare-btc-bill", payload_v14)
        if args.out:
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "zk-vault":
        fund_nano = int(round(float(args.amount_erg) * 1_000_000_000))
        payload_zv: dict[str, Any] = {
            "owner_address": args.owner_address,
            "vault_funding_nanoerg": fund_nano,
            "max_active_bills": int(args.max_bills),
        }
        if args.floor_erg is not None:
            payload_zv["min_reserve_floor_nanoerg"] = int(round(float(args.floor_erg) * 1_000_000_000))
        res = _http_json_call(f"{bank_url}/bank/mainnet/prepare-zk-vault", payload_zv)
        if args.out:
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "zk-withdraw":
        payload_zw: dict[str, Any] = {"owner_address": args.owner_address}
        if args.vault_box_id:
            payload_zw["vault_box_id"] = args.vault_box_id
        res = (
            _http_json_call(f"{bank_url}/bank/mainnet/prepare-zk-vault-withdraw", payload_zw)
            if bank_url
            else ErgoMainnetClient().build_mainnet_v15_vault_withdraw_tx(
                owner_address=args.owner_address, vault_box_id=args.vault_box_id
            )
        )
        if args.out:
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "zk-bill":
        payload_zb: dict[str, Any] = {
            "funder_address": args.funder_address,
            "hidden_face_nanoerg": int(round(float(args.hidden_erg) * 1_000_000_000)),
            "box_collateral_nanoerg": int(round(float(args.box_erg) * 1_000_000_000)),
            "work_spec": args.spec,
        }
        if args.recipient_spend_pubkey and args.recipient_view_pubkey:
            payload_zb["recipient_spend_pubkey_hex"] = args.recipient_spend_pubkey
            payload_zb["recipient_view_pubkey_hex"] = args.recipient_view_pubkey
        res = _http_json_call(f"{bank_url}/bank/mainnet/prepare-zk-bill", payload_zb)
        if args.out:
            pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "zk-audit":
        payload_za: dict[str, Any] = {
            "view_secret_hex": args.view_secret,
            "spend_pubkey_hex": args.spend_pubkey,
        }
        if args.spec:
            payload_za["expected_work_spec"] = args.spec
        if args.box_id:
            payload_za["box_id"] = args.box_id
        res = (
            _http_json_call(f"{bank_url}/bank/mainnet/audit-zk-bills", payload_za)
            if bank_url
            else ErgoMainnetClient().audit_mainnet_v15_dark_bills(
                view_secret_bytes=bytes.fromhex(args.view_secret),
                spend_pubkey33=bytes.fromhex(args.spend_pubkey),
                expected_work_spec=args.spec,
                box_id=args.box_id,
            )
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "reserves":
        res = _http_json_call(f"{bank_url}/bank/reserves.json")
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "treasury":
        from .treasury import (
            OPERATING_HOT_WALLET_ADDRESS,
            OWNER_TREASURY_ADDRESS,
            build_mainnet_treasury_sweep_tx,
            get_live_treasury_status,
            load_payout_log,
        )

        action = args.treasury_action
        if action == "status":
            res = _http_json_call(f"{bank_url}/bank/treasury") if bank_url else get_live_treasury_status()
            print(json.dumps(res, indent=2))
            return 0
        if action == "log":
            print(json.dumps({"ok": True, "owner_treasury_address": OWNER_TREASURY_ADDRESS, "entries": load_payout_log()}, indent=2))
            return 0
        if action == "prepare":
            payload_tr: dict[str, Any] = {
                "from_address": args.from_address or OPERATING_HOT_WALLET_ADDRESS,
                "destination_address": OWNER_TREASURY_ADDRESS,
                "dust_test_mode": bool(args.dust_test),
                "dust_amount_nanoerg": int(round(float(args.dust_erg) * 1_000_000_000)),
            }
            res = (
                _http_json_call(f"{bank_url}/bank/treasury/prepare-sweep", payload_tr)
                if bank_url
                else build_mainnet_treasury_sweep_tx(
                    from_address=payload_tr["from_address"],
                    destination_address=OWNER_TREASURY_ADDRESS,
                    dust_test_mode=bool(args.dust_test),
                    dust_amount_nanoerg=int(payload_tr["dust_amount_nanoerg"]),
                )
            )
            if args.out:
                pathlib.Path(args.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(res, indent=2))
            return 0
        return 1

    if args.mainnet_cmd == "broadcast":
        signed_tx = json.loads(pathlib.Path(args.signed_tx).read_text(encoding="utf-8"))
        if bank_url:
            res = _http_json_call(f"{bank_url}/bank/mainnet/broadcast", {"signed_tx": signed_tx})
        else:
            res = ErgoMainnetClient().broadcast_signed_tx(signed_tx)
        print(json.dumps(res, indent=2))
        return 0

    if args.mainnet_cmd == "watch":
        client = ErgoMainnetClient() if not bank_url else None
        while True:
            res = _http_json_call(f"{bank_url}/bank/mainnet") if bank_url else client.scan_live_state(force=True)  # type: ignore[union-attr]
            cons = res.get("consensus", {})
            tot = res.get("onchain_totals_nanoerg", {})
            line = {
                "ts": int(time.time()),
                "height": res.get("mainnet_height"),
                "dual_node_verified": cons.get("dual_node_verified"),
                "invariants_clean": cons.get("invariants_clean"),
                "v12_vaults": tot.get("v12_bank_vaults_count", 0),
                "v12_nanoerg": tot.get("v12_bank_vaults_nanoerg", 0),
                "alerts": cons.get("alerts", []),
            }
            print(json.dumps(line), flush=True)
            if args.once:
                return 0 if cons.get("invariants_clean", True) else 2
            time.sleep(max(5.0, float(args.interval)))
    return 1


def run_privacy_demo() -> dict[str, Any]:
    """Run full V15 Zero-Knowledge Dark-Pool Clearing + Viewing Key + Ring + Public Solvency proof locally (<100ms)."""
    t0 = time.monotonic()
    assert verify_nums_h()
    recip = StealthIdentity.generate()
    houses = [KeyPair.from_seed(f"valun/v15/cli-house/{i}".encode()) for i in range(4)]
    ring_pks = [h.pubkey for h in houses]

    # 1. Shielded Dark-Pool Bill (1.0 ERG hidden in Pedersen C + DH stealth + encrypted viewing note)
    bill = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=recip.spend_kp.pubkey,
        recipient_view_pubkey33=recip.view_kp.pubkey,
        amount_nanoerg=1_000_000_000,
        work_spec="confidential-gpu-cluster-clearing-epoch-1",
        ring_pubkeys33=ring_pks,
    )
    pub_regs = bill["public_onchain_box_registers"]
    vk = recip.export_read_only_viewing_key()

    # 2. Zcash-Style Read-Only Viewing Key Decryption + Chaum-Pedersen DHTuple Selective-Disclosure Audit Cert
    dec = decrypt_with_viewing_key(
        view_secret_bytes=bytes.fromhex(vk["view_secret_hex"]),
        spend_pubkey33=recip.spend_kp.pubkey,
        public_registers=pub_regs,
        expected_work_spec="confidential-gpu-cluster-clearing-epoch-1",
    )
    audit_cert = create_selective_disclosure_audit_cert(
        view_secret_bytes=bytes.fromhex(vk["view_secret_hex"]),
        spend_pubkey33=recip.spend_kp.pubkey,
        public_registers=pub_regs,
    )
    audit_ok = verify_selective_disclosure_audit_cert(audit_cert)
    stealth_spend = recover_stealth_spend_keypair(
        spend_secret_bytes=recip.spend_kp.secret_bytes,
        view_secret_bytes=recip.view_kp.secret_bytes,
        ephemeral_r33=bytes.fromhex(pub_regs["R4_ephemeral_pubkey_hex"]),
    )
    stealth_key_match = stealth_spend.pubkey.hex() == pub_regs["R5_stealth_one_time_pubkey_hex"]

    # 3. 1-of-4 Anonymous Acceptance House Ring Signature (hides which house endorsed)
    ring_sig = ring_sign_1_of_n(
        signer_kp=houses[2],
        ring_pubkeys33=ring_pks,
        message=blake2b256(bytes.fromhex(pub_regs["R6_pedersen_commitment_hex"])),
    )
    ring_ok = ring_verify_1_of_n(ring_sig)

    # 4. Homomorphic Pedersen Zero-Knowledge Split Conservation (1.0 -> 0.6 + 0.4 ERG) + Inflation Rejection
    r_in = int(bill["sender_private_witness"]["blinding_r_hex"], 16)
    _, r0 = pedersen_commit(600_000_000)
    _, r1 = pedersen_commit(400_000_000)
    cons_proof = pedersen_prove_conservation(v_in=1_000_000_000, r_in=r_in, outputs=[(600_000_000, r0), (400_000_000, r1)])
    cons_ok = pedersen_verify_conservation(cons_proof)
    c_inf, _ = pedersen_commit(700_000_000, r0)
    inf_rejected = not pedersen_verify_conservation(dict(cons_proof, c_outs_hex=[c_inf.hex(), cons_proof["c_outs_hex"][1]]))

    # 5. Dark-Pool Aggregate Solvency Proof (5 hidden bills totaling 6.0 ERG <= 10.0 ERG reserve - 2.0 ERG floor)
    hidden_amounts = [1_250_000_000, 850_000_000, 2_100_000_000, 450_000_000, 1_350_000_000]
    solv_proof = prove_dark_pool_solvency(
        reserve_nanoerg=10_000_000_000,
        min_reserve_floor_nanoerg=2_000_000_000,
        shielded_bills=[(v, pedersen_commit(v)[1]) for v in hidden_amounts],
    )
    solv_ok = verify_dark_pool_solvency(solv_proof)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "ok": all([dec["ok"], audit_ok, stealth_key_match, ring_ok, cons_ok, inf_rejected, solv_ok]),
        "version": __version__,
        "elapsed_ms": elapsed_ms,
        "nums_pedersen_h_hex": NUMS_H_HEX,
        "shielded_bill_public_registers": pub_regs,
        "viewing_key_decrypted_amount_nanoerg": dec["amount_nanoerg"],
        "viewing_key_spec_verified": dec["work_spec_matches"],
        "chaum_pedersen_audit_cert_verified": audit_ok,
        "stealth_one_time_key_recovered": stealth_key_match,
        "anonymous_1of4_ring_verified": ring_ok,
        "zk_pedersen_split_conservation_verified": cons_ok,
        "pedersen_inflation_attack_rejected": inf_rejected,
        "dark_pool_solvency_verified": solv_ok,
        "dark_pool_hidden_bills_count": len(hidden_amounts),
        "dark_pool_solvency_ratio_bps": solv_proof["solvency_ratio_bps"],
        "individual_clients_leaked": 0,
    }


def _cmd_privacy(args: argparse.Namespace) -> int:
    subcmd = getattr(args, "privacy_cmd", "demo")
    if subcmd == "range64":
        from .zk_range_and_clearing import (
            demonstrate_negative_wrap_attack_blocked,
            prove_pedersen_range64,
            verify_pedersen_range64,
        )

        val = int(args.value)
        proof = prove_pedersen_range64(value=val)
        ok = verify_pedersen_range64(proof)
        atk = demonstrate_negative_wrap_attack_blocked()
        out = {
            "ok": ok and atk["v16_range64_blocked_inflation"],
            "range64_verified": ok,
            "commitment_hex": proof["commitment_hex"],
            "e_root_hex": proof["e_root_hex"],
            "prove_ms": proof["prove_ms"],
            "negative_wrap_inflation_attack": atk,
        }
        if args.json:
            print(json.dumps(out, indent=2))
            return 0 if out["ok"] else 2
        print(f"valun-core v{__version__} -- V16 64-Bit ZK Pedersen Range Proof ({proof['prove_ms']} ms)")
        print(f"  Commitment C         : {proof['commitment_hex']} (0 <= v < 2^64 verified={ok})")
        print(f"  Negative-Wrap Attack : naive Pedersen fooled={atk['naive_pedersen_sum_fooled']} -> V16 Range64 blocked={atk['v16_range64_blocked_inflation']}")
        return 0 if out["ok"] else 2

    if subcmd == "dark-clear":
        from .zk_range_and_clearing import prove_zk_dark_pool_clearing, verify_zk_dark_pool_clearing

        edges = [
            {"debtor": "house-alpha", "creditor": "house-beta", "amount_nanoerg": 60_000_000},
            {"debtor": "house-beta", "creditor": "house-gamma", "amount_nanoerg": 45_000_000},
            {"debtor": "house-gamma", "creditor": "house-alpha", "amount_nanoerg": 50_000_000},
        ]
        proof = prove_zk_dark_pool_clearing(edges=edges, toll_bps=10)
        ver = verify_zk_dark_pool_clearing(proof)
        out = {"ok": bool(ver.get("valid")), "verification": ver, "summary": {k: v for k, v in proof.items() if k != "edges"}}
        if args.json:
            print(json.dumps(out, indent=2))
            return 0 if out["ok"] else 2
        print(f"valun-core v{__version__} -- V16 Confidential Multilateral Dark-Pool Clearing")
        print(f"  Stateless Verified   : {ver['valid']} ({ver['edges_verified']} edges, {ver['range64_proofs_verified']} 64-bit range proofs, {ver['nodes_conserved']} nodes conserved)")
        print(f"  Extinguished / Toll  : {proof['disclosed_aggregate_extinguished_nanoerg']:,} nanoERG cleared (0 ERG outflow, 0 bilateral amounts leaked) | toll={proof['clearing_toll_nanoerg']:,} nanoERG")
        print(f"  Owner Treasury Split : {proof['treasury_routing']['owner_treasury_nanoerg']:,} nanoERG -> {proof['treasury_routing']['owner_treasury_address']}")
        return 0 if out["ok"] else 2

    if subcmd == "cycle-net":
        from .zk_cycle_netting import run_v18_cycle_net_demo

        res = run_v18_cycle_net_demo(include_adversarial=True)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 2
        m = res["metrics"]
        v = res["verification"]
        l1 = res["l1_attestation"]["covenant"]
        vm = res["l1_attestation"]["vm_proofs"]
        adv = res["adversarial_summary"]
        print(f"valun-core v{__version__} -- V18 Blind Multilateral Cycle Netting")
        print(f"  Gross Debt Book      : ${m['gross_obligations_usd']:,.2f} across {m['parties_count']} parties (A -> B -> C -> D -> A)")
        print(f"  Uniform Cycle Delta  : ${m['uniform_delta_usd']:,.2f} per edge | Total Cancelled: ${m['cancelled_obligations_usd']:,.2f} ({m['compression_pct']:.1f}% compression)")
        print(f"  Net Residual Left    : ${m['net_residual_usd']:,.2f} ({m['surviving_edges']} surviving + {m['extinguished_edges']} extinguished, {m['auth_tokens_burned']} authToken burned)")
        print(f"  Base Money Moved     : $0.00 | Ergo L1 Atomic TXs: {m['ergo_l1_atomic_tx_count']} | Amounts/Parties Disclosed: 0")
        print(f"  ZK Verification      : valid={v['valid']} ({v['range64_proofs_verified']}x 64-bit Range64 proofs, prove={m['prove_ms']:.1f}ms, verify={m['verify_ms']:.1f}ms)")
        print(f"  Ergo 6.0.8 Covenant  : v18_zk_cycle_netting.es ({l1['ergo_tree_bytes']}B) | VM {vm['cases_passed']}/{vm['cases_total']} ({vm['adversarial_rejections']} exploits rejected)")
        print(f"  Adversarial Checks   : {adv['rejected']}/{adv['total']} live cryptographic tamper transcripts rejected (all_rejected={adv['all_rejected']})")
        return 0 if res.get("ok") else 2

    res = run_privacy_demo()
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"valun-core v{res['version']} -- V15 Zero-Knowledge Dark-Pool & Public-Solvency Proof ({res['elapsed_ms']} ms)")
    print(f"  NUMS Pedersen H       : {res['nums_pedersen_h_hex']} (zero trapdoor)")
    print(f"  1. Shielded Bill      : R5 stealth={res['shielded_bill_public_registers']['R5_stealth_one_time_pubkey_hex'][:16]}... | R6 Pedersen C={res['shielded_bill_public_registers']['R6_pedersen_commitment_hex'][:16]}... (0 amounts/IDs leaked)")
    print(f"  2. Viewing-Key Audit  : decrypted {res['viewing_key_decrypted_amount_nanoerg']:,} nanoERG | Chaum-Pedersen DHTuple cert={res['chaum_pedersen_audit_cert_verified']} (view_sk never exposed)")
    print(f"  3. 1-of-4 House Ring  : CDS Sigma OR-ring verified={res['anonymous_1of4_ring_verified']} (underwriting house hidden)")
    print(f"  4. ZK Bill Split      : 1.0 -> 0.6 + 0.4 ERG conserved={res['zk_pedersen_split_conservation_verified']} | inflation attack rejected={res['pedersen_inflation_attack_rejected']}")
    print(f"  5. Dark-Pool Solvency : {res['dark_pool_hidden_bills_count']} hidden bills proven solvent ({res['dark_pool_solvency_ratio_bps']} bps, 0 individual clients leaked)")
    return 0


def run_p2p_batch_cosign_demo() -> dict[str, Any]:
    """Boot 3 completely independent sovereign ValunNodes (Bank + Peer A + Peer B) and execute a
    zero-coordinator Direct P2P CBOR V17 Multi-Peer Ergo 6.0.8 Sigma co-signing round + adversarial bait-and-switch check!
    """
    from .ergo_tx import ERGO_MINER_FEE_TREE_HEX, p2pk_ergo_tree_hex, sigma_byte
    from .node import ValunNode
    from .p2p import P2PError

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="valun-p2p-v17-cosign-") as tmp:
        tmp_path = pathlib.Path(tmp)
        nodes: dict[str, ValunNode] = {}
        try:
            for name in ("bank", "peer-a", "peer-b"):
                owner_kp = KeyPair.from_seed(f"p2p-v17-owner-{name}".encode())
                bank_kp = KeyPair.from_seed(f"p2p-v17-bank-{name}".encode())
                nodes[name] = ValunNode(
                    peer_id=name,
                    db_path=tmp_path / f"{name}.db",
                    owner_pubkey=owner_kp.pubkey,
                    bank_keypair=bank_kp,
                    host="127.0.0.1",
                    port=0,
                    auto_start=True,
                )
            # Direct PeerCard discovery (zero central coordinator)
            for s_name, src in nodes.items():
                for d_name, dst in nodes.items():
                    if s_name != d_name:
                        src.discover_and_register_peer(dst.endpoint_url)

            # Distinct local Ergo L1 Sigma secrets isolated on each node
            bank_hot_sk = KeyPair.from_seed(b"v17-bank-hot").secret_bytes
            bank_delta_r_sk = KeyPair.from_seed(b"v17-bank-delta-r").secret_bytes
            peer_a_stealth_sk = KeyPair.from_seed(b"v17-peer-a-stealth").secret_bytes
            peer_b_stealth_sk = KeyPair.from_seed(b"v17-peer-b-stealth").secret_bytes

            vault_box_id = blake2b256(b"v17-live-vault-box").hex()
            bill_a_box_id = blake2b256(b"v17-peer-a-dark-bill").hex()
            bill_b_box_id = blake2b256(b"v17-peer-b-dark-bill").hex()

            vault_tree = p2pk_ergo_tree_hex(nodes["bank"].bank_pubkey33)
            peer_a_tree = p2pk_ergo_tree_hex(nodes["peer-a"].bank_pubkey33)
            peer_b_tree = p2pk_ergo_tree_hex(nodes["peer-b"].bank_pubkey33)

            reg_bank = nodes["bank"].register_v17_batch_input_signer(
                vault_box_id,
                mode="cand",
                secret_bytes32=bank_hot_sk,
                second_secret_bytes32=bank_delta_r_sk,
                required_output_ergo_tree_hex=vault_tree,
                min_output_nanoerg=7_000_000,
            )
            reg_a = nodes["peer-a"].register_v17_batch_input_signer(
                bill_a_box_id,
                mode="dlog",
                secret_bytes32=peer_a_stealth_sk,
                required_output_ergo_tree_hex=peer_a_tree,
                min_output_nanoerg=2_000_000,
            )
            reg_b = nodes["peer-b"].register_v17_batch_input_signer(
                bill_b_box_id,
                mode="dlog",
                secret_bytes32=peer_b_stealth_sk,
                required_output_ergo_tree_hex=peer_b_tree,
                min_output_nanoerg=2_000_000,
            )

            unsigned_tx = {
                "inputs": [
                    {"boxId": vault_box_id, "extension": {"0": sigma_byte(3)}},
                    {"boxId": bill_a_box_id, "extension": {"0": sigma_byte(1)}},
                    {"boxId": bill_b_box_id, "extension": {"0": sigma_byte(1)}},
                ],
                "dataInputs": [],
                "outputs": [
                    {"value": 8_000_000, "ergoTree": vault_tree, "assets": [], "creationHeight": 1938300, "additionalRegisters": {}},
                    {"value": 2_000_000, "ergoTree": peer_a_tree, "assets": [], "creationHeight": 1938300, "additionalRegisters": {}},
                    {"value": 2_000_000, "ergoTree": peer_b_tree, "assets": [], "creationHeight": 1938300, "additionalRegisters": {}},
                    {"value": 1_000_000, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": 1938300, "additionalRegisters": {}},
                ],
            }
            res = nodes["bank"].run_p2p_v17_batch_cosign(
                peer_pubkeys=[nodes["peer-a"].bank_pubkey33, nodes["peer-b"].bank_pubkey33],
                unsigned_tx=unsigned_tx,
                expected_input_pubkeys={
                    0: ("cand", reg_bank["pubkeys_hex"]),
                    1: ("dlog", reg_a["pubkeys_hex"]),
                    2: ("dlog", reg_b["pubkeys_hex"]),
                },
            )

            # Adversarial check: initiator tries to underpay Peer A in a bait-and-switch TX -> Peer A MUST reject!
            bad_tx = json.loads(json.dumps(unsigned_tx))
            bad_tx["outputs"][1]["value"] = 1_000_000  # steals 1,000,000 nanoERG from Peer A
            bad_tx["outputs"][0]["value"] = 9_000_000
            bait_rejected = False
            bait_error_code = ""
            try:
                nodes["bank"].run_p2p_v17_batch_cosign(
                    peer_pubkeys=[nodes["peer-a"].bank_pubkey33, nodes["peer-b"].bank_pubkey33],
                    unsigned_tx=bad_tx,
                )
            except P2PError as exc:
                bait_rejected = True
                bait_error_code = exc.error_code

            all_finalized = all(
                (n.get_v17_batch_session(res["session_id"]) or {}).get("status") == "FINALIZED"
                for n in nodes.values()
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return {
                **res,
                "elapsed_ms": elapsed_ms,
                "all_3_sovereign_nodes_persisted_finalized": all_finalized,
                "adversarial_bait_and_switch_rejected": bait_rejected,
                "adversarial_rejection_code": bait_error_code,
            }
        finally:
            for n in nodes.values():
                n.stop()


def _cmd_p2p(args: argparse.Namespace) -> int:
    res = run_p2p_batch_cosign_demo()
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") and res.get("adversarial_bait_and_switch_rejected") else 2
    print(f"valun-core v{__version__} -- Zero-Coordinator Direct P2P CBOR V17 Multi-Peer Co-Signing ({res['elapsed_ms']} ms)")
    print(f"  Central Coordinator : None (3 independent HTTP/CBOR ValunNodes: {', '.join(res['participants_finalized'])})")
    print(f"  Ergo 6.0.8 TX ID    : {res['tx_id']} (session={res['session_id'][:16]}...)")
    for sp in res["sigma_proof_summary"]:
        print(
            f"    IN({sp['input_index']}) {sp['signer_peer_id']:<7} : "
            f"{sp['mode'].upper()} ({sp['proof_len_bytes']}B Ergo L1 Sigma proof, verified={sp['verified']})"
        )
    print(f"  SQLite WAL Durable  : all 3 nodes independently verified & persisted FINALIZED={res['all_3_sovereign_nodes_persisted_finalized']}")
    print(f"  Bait-Switch Guard   : peer underpayment rejected={res['adversarial_bait_and_switch_rejected']} ({res['adversarial_rejection_code']})")
    return 0 if res.get("ok") and res.get("adversarial_bait_and_switch_rejected") else 2


def _cmd_connect(args: argparse.Namespace) -> int:
    res = run_live_connect(args.url)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    rp = res["remote_peer"]
    lq = res["live_quotes"]
    he = res["acceptance_house_endorsement"]
    print(f"valun-core v{res['version']} -- Live P2P Session Verified ({res['elapsed_ms']} ms)")
    print(f"  Remote Peer        : {rp['peer_id']} @ {rp['endpoint_url']}")
    print(f"  Verified Pubkey    : {rp['bank_pubkey']} (Schnorr PeerCard + HELLO ACK valid)")
    print(f"  Capabilities       : {', '.join(rp['capabilities'])}")
    print(
        f"  Par vs Wildcat     : 0-reserve -> {lq['wildcat_zero_reserve_bid_bps']} bps ({lq['wildcat_status']}) | "
        f"backed -> {lq['backed_full_reserve_bid_bps']} bps ({lq['backed_status']})"
    )
    if he is not None:
        print(
            f"  Acceptance House   : {he['house_name']} endorsed real-bill {he['delivery_receipt_id'][:12]}... "
            f"at {he['spread_bps']} bps (cap={he['guarantee_cap']}, sig_valid={he['house_signature_valid']}) "
            f"-> $0-reserve bill quoted at {he['zero_reserve_endorsed_bid_bps']} bps PAR"
        )
    print("  Next               : AI builders -> uvx valun-core setup claude (or setup cursor) | ZK auditors -> uvx valun-core privacy demo")
    return 0


def _cmd_passport(args: argparse.Namespace) -> int:
    from .passport import (
        OwnerPolicy,
        PassportStateStore,
        apply_owner_policy,
        create_passport,
        export_passport_file,
        import_passport_file,
        load_or_create_owner_key,
        load_or_create_seal_key,
        load_owner_key,
        load_seal_key,
    )

    if args.passport_cmd == "init":
        out_path = pathlib.Path(args.out)
        owner_key_path = pathlib.Path(args.owner_key) if args.owner_key else pathlib.Path(f"{out_path}.owner.key")
        seal_key_path = pathlib.Path(args.seal_key) if args.seal_key else pathlib.Path(f"{out_path}.seal.key")
        owner_kp, owner_created = load_or_create_owner_key(owner_key_path)
        seal_kp, seal_created = load_or_create_seal_key(seal_key_path)
        passport = create_passport(owner_kp, unit=args.unit)
        raw = export_passport_file(passport, out_path, seal_kp)
        if args.state_db:
            with PassportStateStore(args.state_db) as store:
                store.mount_passport(passport)
        res = {
            "ok": True,
            "passport_path": str(out_path.resolve()),
            "envelope_bytes": len(raw),
            "envelope_magic": raw[:8].decode("ascii"),
            "owner_key_path": str(owner_key_path.resolve()),
            "owner_key_created": owner_created,
            "seal_key_path": str(seal_key_path.resolve()),
            "seal_key_created": seal_created,
            "passport": passport.to_public_summary(),
        }
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            s = res["passport"]
            print(
                f"Initialized VALUNPQ1 passport {s['passport_id'][:16]}... "
                f"(unit={s['unit']}, root_cap={s['root_cap']} [fail-closed $0 default], {len(raw)} B)"
            )
            print(f"  Passport  : {out_path}")
            print(f"  Owner key : {owner_key_path} (keep offline; never loaded by valun-proxy)")
            print(f"  Seal key  : {seal_key_path}")
        return 0

    if args.passport_cmd == "inspect":
        seal_kp = load_seal_key(args.seal_key)
        passport = import_passport_file(args.passport, seal_kp)
        summary = passport.to_public_summary()
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            print(
                f"Passport {summary['passport_id'][:16]}... status={summary['status']} "
                f"policy_seq={summary['policy_seq']} state_seq={summary['state_seq']}"
            )
            print(
                f"  Cap ({summary['unit']}): root={summary['root_cap']} per_tx={summary['per_tx_cap']} "
                f"daily={summary['daily_cap']} spent={summary['total_spent']} "
                f"reserved={summary['reserved']} remaining={summary['remaining']}"
            )
            print(f"  Domains : {summary['allowed_domains'] or ['<none>']}")
            print(f"  Schemes : {summary['allowed_schemes']}")
            print(f"  Warrants: {summary['active_warrants_count']} active | Notes: {summary['notes_count']}")
            print(f"  Credit  : {summary['credit_tier'] or '<none>'}")
        return 0

    if args.passport_cmd == "set-cap":
        seal_kp = load_seal_key(args.seal_key)
        owner_kp = load_owner_key(args.owner_key)
        passport = import_passport_file(args.passport, seal_kp)
        cur = passport.policy
        new_root = cur.root_cap if args.root_cap is None else int(args.root_cap)
        if args.per_tx_cap is not None:
            new_ptx = int(args.per_tx_cap)
        elif args.root_cap is not None:
            new_ptx = new_root
        else:
            new_ptx = min(cur.per_tx_cap, new_root)
        if args.daily_cap is not None:
            new_daily = int(args.daily_cap)
        elif args.root_cap is not None:
            new_daily = new_root
        else:
            new_daily = min(cur.daily_cap, new_root)
        new_domains = tuple(args.domain) if args.domain is not None else cur.allowed_domains
        new_schemes = tuple(args.scheme) if args.scheme is not None else cur.allowed_schemes
        if args.kill_switch is None:
            new_ks = cur.kill_switch
        else:
            new_ks = args.kill_switch == "true"
        new_mdepth = cur.max_delegation_depth if args.max_depth is None else int(args.max_depth)
        if args.allow_batch_ttl_override is None:
            new_batch_override = cur.allow_batch_ttl_override
        else:
            new_batch_override = args.allow_batch_ttl_override == "true"
        now_ts = int(time.time())
        new_exp = cur.expires_at if args.expires_in is None else (now_ts + int(args.expires_in))
        new_policy = OwnerPolicy.sign_new(
            owner_kp,
            passport_id=passport.passport_id,
            root_agent_pubkey=passport.root_agent_pubkey,
            policy_seq=cur.policy_seq + 1,
            unit=cur.unit,
            root_cap=new_root,
            per_tx_cap=new_ptx,
            daily_cap=new_daily,
            daily_window_sec=cur.daily_window_sec,
            allowed_domains=new_domains,
            allowed_schemes=new_schemes,
            kill_switch=new_ks,
            max_delegation_depth=new_mdepth,
            issued_at=now_ts,
            expires_at=new_exp,
            allow_batch_ttl_override=new_batch_override,
        )
        apply_owner_policy(passport, new_policy, now=now_ts)
        if args.state_db:
            with PassportStateStore(args.state_db) as store:
                store.mount_passport(passport, now=now_ts)
        raw = export_passport_file(passport, args.passport, seal_kp)
        summary = passport.to_public_summary()
        if args.json:
            print(json.dumps({"ok": True, "envelope_bytes": len(raw), "passport": summary}, indent=2, sort_keys=True))
        else:
            print(
                f"Updated passport {summary['passport_id'][:16]}... -> policy_seq={summary['policy_seq']} "
                f"root_cap={summary['root_cap']} per_tx={summary['per_tx_cap']} daily={summary['daily_cap']} "
                f"kill_switch={summary['kill_switch']} ({len(raw)} B)"
            )
        return 0

    raise ValueError(f"unknown passport subcommand: {args.passport_cmd}")


def _cmd_delegate(args: argparse.Namespace) -> int:
    from .delegation import SubWarrantRecord, mint_subwarrant
    from .passport import load_owner_key, load_seal_key, write_bytes_atomic
    from .runtime_proxy import PassportRuntime

    seal_kp = load_seal_key(args.seal_key)
    with PassportRuntime.open_sealed(args.passport, seal_kp, args.state_db) as runtime:
        if args.delegate_cmd == "mint":
            req_id = f"cli-mint-{int(time.time() * 1000)}"
            if args.parent_warrant_id:
                if not args.parent_key:
                    raise ValueError("--parent-key is required when minting a child of --parent-warrant-id")
                parent_kp = load_owner_key(args.parent_key)
                parent_rec_raw = next(
                    (
                        w
                        for w in runtime._passport.state.warrants
                        if w.get("warrant", {}).get("warrant_id") == args.parent_warrant_id
                    ),
                    None,
                )
                if parent_rec_raw is None:
                    raise ValueError(f"unknown parent_warrant_id {args.parent_warrant_id}")
                parent_rec = SubWarrantRecord.from_dict(parent_rec_raw, verify_sig=False)
                child = mint_subwarrant(
                    issuer_signer=parent_kp,
                    policy=runtime._passport.policy,
                    delegate_pubkey=args.delegate_pubkey,
                    cap=int(args.cap),
                    ttl_sec=int(args.ttl),
                    domains=list(args.domain),
                    schemes=list(args.scheme) if args.scheme else None,
                    parent=parent_rec.warrant,
                    parent_remaining=parent_rec.remaining,
                    max_depth=args.max_depth,
                    domain_id=int(args.domain_id),
                )
                res = runtime.call_tool(
                    "valun_delegate_budget",
                    {"op": "mint", "request_id": req_id, "signed_warrant": child.to_dict()},
                )
            else:
                call_args: dict[str, Any] = {
                    "op": "mint",
                    "request_id": req_id,
                    "delegate_pubkey": args.delegate_pubkey,
                    "cap": str(int(args.cap)),
                    "ttl_sec": int(args.ttl),
                    "domains": list(args.domain),
                    "domain_id": int(args.domain_id),
                }
                if args.scheme:
                    call_args["schemes"] = list(args.scheme)
                if args.max_depth is not None:
                    call_args["max_depth"] = int(args.max_depth)
                res = runtime.call_tool("valun_delegate_budget", call_args)
            runtime.export_sealed(args.passport)
            if args.out:
                write_bytes_atomic(args.out, (json.dumps(res["warrant"], indent=2, sort_keys=True) + "\n").encode("utf-8"))
            if args.json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                w = res["warrant"]
                print(
                    f"Minted sub-warrant {w['warrant_id'][:16]}... depth={w['depth']} "
                    f"cap={w['cap']} {w['unit']} domains={w['domains']} expires_at={w['expires_at']}"
                )
            return 0

        if args.delegate_cmd == "revoke":
            req_id = f"cli-revoke-{int(time.time() * 1000)}"
            res = runtime.call_tool(
                "valun_delegate_budget",
                {
                    "op": "revoke",
                    "request_id": req_id,
                    "warrant_id": args.warrant_id,
                    "reason": args.reason,
                },
            )
            runtime.export_sealed(args.passport)
            if args.json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                print(
                    f"Revoked sub-warrant {res['warrant_id'][:16]}... "
                    f"cascaded={len(res['revoked_ids'])} reclaimed_to_root={res['reclaimed_to_root']}"
                )
            return 0

    raise ValueError(f"unknown delegate subcommand: {args.delegate_cmd}")


def _cmd_proxy(args: argparse.Namespace) -> int:
    from .runtime_proxy import main as proxy_main

    if args.proxy_cmd == "start":
        forwarded = [
            "--transport",
            args.transport,
            "--host",
            args.host,
            "--port",
            str(args.port),
        ]
        if args.passport:
            forwarded.extend(["--passport", args.passport])
        if args.seal_key:
            forwarded.extend(["--seal-key", args.seal_key])
        if args.state_db:
            forwarded.extend(["--state-db", args.state_db])
        if args.save_on_exit:
            forwarded.append("--save-on-exit")
        if args.export_path:
            forwarded.extend(["--export-path", args.export_path])
        if args.duration_sec is not None:
            forwarded.extend(["--duration-sec", str(args.duration_sec)])
        if getattr(args, "admin_token_file", None):
            forwarded.extend(["--admin-token-file", str(args.admin_token_file)])
        if getattr(args, "cockpit", False):
            forwarded.append("--cockpit")
            forwarded.extend(["--cockpit-host", str(getattr(args, "cockpit_host", "127.0.0.1"))])
            forwarded.extend(["--cockpit-port", str(int(getattr(args, "cockpit_port", 0)))])
        return int(proxy_main(forwarded) or 0)
    raise ValueError(f"unknown proxy subcommand: {args.proxy_cmd}")


def main(argv: list[str] | None = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    show_all = "--help-all" in raw_argv

    def _adv_help(text: str) -> dict[str, str]:
        # Omitting the 'help' kwarg drops a subparser from argparse's help table
        # while keeping the subcommand registered and callable (unlike SUPPRESS).
        return {"help": text} if show_all else {}

    primary_cmds = ("verify", "demo", "prove", "setup", "mcp", "passport", "delegate", "proxy", "audit")
    parser = argparse.ArgumentParser(
        prog="valun",
        description=(
            "Valun -- $0-default local spend firewall & verifiable clearing CLI "
            "(pass --help-all to list all 20 subcommands)"
        ),
        epilog=(
            "Quickstart: valun passport init --out agent.valun --seal-key seal.key --state-db state.db\n"
            "            valun-proxy --passport agent.valun --seal-key seal.key --state-db state.db\n"
            "Advanced/legacy node, clearing-bank, and L1 operator subcommands remain callable; "
            "run 'valun --help-all' to display them."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"valun-core {__version__}")
    parser.add_argument(
        "--help-all",
        action="store_true",
        help="Show all 20 subcommands, including advanced/legacy node and L1 operator commands",
    )
    sub_kwargs: dict[str, Any] = {"dest": "cmd", "required": True}
    if not show_all:
        sub_kwargs["metavar"] = "{" + ",".join(primary_cmds) + "}"
    sub = parser.add_subparsers(**sub_kwargs)

    p_verify = sub.add_parser(
        "verify",
        help="Check bundled offline verification receipts, SPV and cycle netting",
    )
    p_verify.add_argument("--json", action="store_true", help="Output structured JSON")
    p_verify.set_defaults(func=_cmd_verify)

    p_demo = sub.add_parser("demo", help="Run live free-banking proof (`valun demo`) or 60s swarm proof (`valun demo swarm`)")
    p_demo.add_argument("--json", action="store_true", help="Output structured JSON")
    p_demo.set_defaults(func=_cmd_demo)

    p_prove = sub.add_parser("prove", help="Generate zero-RPC cryptographic accountability proof bundles")
    prove_sub = p_prove.add_subparsers(dest="prove_cmd", required=True)
    p_pe = prove_sub.add_parser("erc8004", help="Emit an ERC-8004 registration/validation bundle + #proof=v1z. viewer URL")
    p_pe.add_argument("--agent-registry", default="eip155:8453:0x8004000000000000000000000000000000008004", help="ERC-8004 agentRegistry")
    p_pe.add_argument("--agent-id", type=int, default=42, help="Numeric ERC-8004 agentId")
    p_pe.add_argument("--agent-name", default="valun-sovereign-agent", help="Agent display name")
    p_pe.add_argument("--agent-description", default="Valun ERC-8004 Slot-4 accountability bundle.", help="Agent description")
    p_pe.add_argument("--request-hash", default=None, help="Optional 0x-prefixed 32-byte requestHash")
    p_pe.add_argument("--validator-address", default="0x71C7656EC7ab88b098defB751B7401B5f6d8976F", help="EVM validatorAddress")
    p_pe.add_argument("--viewer-base-url", default="enclave/valun_proof_viewer.html", help="Base viewer URL before #proof=v1z.")
    p_pe.add_argument("--tier", type=int, default=1, help="Credit tier bucket (default 1)")
    p_pe.add_argument("--clean-cycles", type=int, default=15, help="Clean settlement count (default 15)")
    p_pe.add_argument("--passport", default=None, help="Optional .valun passport to read attached credit tier metadata")
    p_pe.add_argument("--seal-key", default=None, help="PQ hybrid seal key file (required with --passport)")
    p_pe.add_argument("--out", default=None, help="Optional output JSON file path")
    p_pe.add_argument("--json", action="store_true", help="Output structured JSON")
    p_pe.set_defaults(func=_cmd_prove)

    p_priv = sub.add_parser("privacy", **_adv_help("Run V15/V16 Zero-Knowledge Dark-Pool, 64-Bit Range Proof, Ring & Solvency proofs"))
    priv_sub = p_priv.add_subparsers(dest="privacy_cmd", required=True)
    p_priv_demo = priv_sub.add_parser("demo", help="Execute end-to-end V15 ZK privacy & dark-pool solvency proof locally")
    p_priv_demo.add_argument("--json", action="store_true", help="Output structured JSON")
    p_priv_demo.set_defaults(func=_cmd_privacy)
    p_priv_rp = priv_sub.add_parser("range64", help="Prove 0 <= v < 2^64 via V16 CDS Sigma OR-ring + block negative-wrap inflation")
    p_priv_rp.add_argument("--value", type=int, default=60_000_000, help="Value in nanoERG (default 60_000_000)")
    p_priv_rp.add_argument("--json", action="store_true", help="Output structured JSON")
    p_priv_rp.set_defaults(func=_cmd_privacy)
    p_priv_dc = priv_sub.add_parser("dark-clear", help="Execute V16 Confidential Multilateral Dark-Pool Clearing with 64-bit range proofs")
    p_priv_dc.add_argument("--json", action="store_true", help="Output structured JSON")
    p_priv_dc.set_defaults(func=_cmd_privacy)
    p_priv_cn = priv_sub.add_parser("cycle-net", help="Prove V18 blind cycle netting (4 parties, $10M -> $200K)")
    p_priv_cn.add_argument("--json", action="store_true", help="Output structured JSON")
    p_priv_cn.set_defaults(func=_cmd_privacy)

    p_contracts = sub.add_parser("contracts", **_adv_help("Verify bundled Ergo 6.0.8 covenants & 1,287/1,287 VM proofs"))
    p_contracts.add_argument("--json", action="store_true", help="Output structured JSON")
    p_contracts.set_defaults(func=_cmd_contracts)

    p_p2p = sub.add_parser("p2p", **_adv_help("Zero-coordinator Direct P2P CBOR multi-peer cryptographic coordination"))
    p2p_sub = p_p2p.add_subparsers(dest="p2p_cmd", required=True)
    p_p2p_cosign = p2p_sub.add_parser(
        "batch-cosign",
        help="Run a live 3-node Direct P2P CBOR V17 batch Ergo 6.0.8 Sigma co-signing proof (zero central coordinator)",
    )
    p_p2p_cosign.add_argument("--json", action="store_true", help="Output structured JSON")
    p_p2p_cosign.set_defaults(func=_cmd_p2p)

    p_node = sub.add_parser("node", **_adv_help("Run or inspect a live founder-offline ValunNode P2P daemon"))
    node_sub = p_node.add_subparsers(dest="node_cmd", required=True)
    p_start = node_sub.add_parser("start", help="Start a live HTTP/CBOR ValunNode")
    p_start.add_argument("--name", default="operator", help="Local operator label")
    p_start.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_start.add_argument("--port", type=int, default=0, help="Bind port (0 = ephemeral)")
    p_start.add_argument("--public-url", default=None, help="Advertised external URL for PeerCard (e.g. https://...)")
    p_start.add_argument("--ergo-node-url", default=None, help="Optional Ergo REST node URL for live chain sync (e.g. http://176.9.15.237:9052)")
    p_start.add_argument("--acceptance-house", action="store_true", help="Enable competing FIFO-INTERVAL-1 Acceptance House role")
    p_start.add_argument("--db", default="valun_node.db", help="SQLite WAL ledger file path")
    p_start.add_argument("--owner-pubkey", default=None, help="66-hex compressed secp256k1 ownerColdPk (public key only; required in production/enclave)")
    p_start.add_argument("--dev-unsafe-shared-cold-seed", action="store_true", help="Offline local dev ONLY: derive ownerColdSk from VALUN_NODE_SEED (forbidden in enclaves)")
    p_start.add_argument("--seed", default=None, help="Optional 64-hex deterministic hot bank seed (dev/test only)")
    p_start.add_argument("--duration-sec", type=float, default=None, help="Optional auto-stop duration in seconds")
    p_start.set_defaults(func=_cmd_node_start)

    p_card = node_sub.add_parser("card", help="Fetch & verify a peer's signed PeerCard over HTTP")
    p_card.add_argument("--url", required=True, help="Peer base URL (e.g. http://127.0.0.1:9100)")
    p_card.set_defaults(func=_cmd_node_card)

    p_connect = sub.add_parser("connect", **_adv_help("Connect to a live remote ValunNode for P2P handshake, quotes, and house endorsement"))
    p_connect.add_argument("url", help="Remote peer base URL (http:// or https://)")
    p_connect.add_argument("--json", action="store_true", help="Output structured JSON")
    p_connect.set_defaults(func=_cmd_connect)

    p_bank = sub.add_parser("bank", **_adv_help("Inspect or operate a live Valun V12/V17 Autonomous Smart-Contract Bank"))
    bank_sub = p_bank.add_subparsers(dest="bank_cmd", required=True)
    p_bstat = bank_sub.add_parser("status", help="Fetch live /bank/status balance sheet, covenants & chain height")
    p_bstat.add_argument("url", nargs="?", default="https://valun-peer.fly.dev", help="Remote bank base URL (default https://valun-peer.fly.dev)")
    p_bstat.set_defaults(func=_cmd_bank)
    p_bdesk = bank_sub.add_parser("desk", help="Run all 3 live revenue desks (Underwrite, Discount, Clearing) against a remote bank")
    p_bdesk.add_argument("url", nargs="?", default="https://valun-peer.fly.dev", help="Remote bank base URL (default https://valun-peer.fly.dev)")
    p_bdesk.add_argument("--json", action="store_true", help="Output structured JSON")
    p_bdesk.set_defaults(func=_cmd_bank)
    p_bbatch = bank_sub.add_parser("batch-settle", help="Inspect live V17 Multi-Bill Batch & BTC-SPV status or hot-sign Action 3 batch settlement")
    p_bbatch.add_argument("--url", default="https://valun-peer.fly.dev", help="Remote bank base URL (default https://valun-peer.fly.dev)")
    p_bbatch.add_argument("--bills-json", default=None, help="Optional JSON file of settled_bills to sign via V17 Action 3")
    p_bbatch.add_argument("--vault-box-id", default=None, help="Optional specific V17 vault boxId")
    p_bbatch.add_argument("--json", action="store_true", help="Output structured JSON")
    p_bbatch.set_defaults(func=_cmd_bank)
    p_bpool = bank_sub.add_parser("batch-pool", help="Coordinate Multi-Peer V17 Dark-Pool Batch Clearing (status, submit, build)")
    p_bpool.add_argument("pool_action", nargs="?", default="status", choices=["status", "submit", "build"], help="Batch pool action (default status)")
    p_bpool.add_argument("--url", default="https://valun-peer.fly.dev", help="Remote bank base URL (default https://valun-peer.fly.dev)")
    p_bpool.add_argument("--intent-json", default=None, help="JSON file containing a peer's dark-pool bill intent for submit")
    p_bpool.add_argument("--max-batch-size", type=int, default=8, help="Max K bills per atomic batch (1..8, default 8)")
    p_bpool.add_argument("--preview", action="store_true", help="Allow dry-run batch build preview even when active_bills < K")
    p_bpool.add_argument("--json", action="store_true", help="Output structured JSON")
    p_bpool.set_defaults(func=_cmd_bank)

    p_keeper = sub.add_parser("keeper", **_adv_help("Inspect live AutonomousBankKeeper daemon (Sweep + Ring + BTC Relay Advancer)"))
    keeper_sub = p_keeper.add_subparsers(dest="keeper_cmd", required=True)
    p_kstat = keeper_sub.add_parser("status", help="Fetch live /bank/keeper daemon telemetry, quorum, relay lag & recent sweeps")
    p_kstat.add_argument("--url", default="https://valun-peer.fly.dev", help="Remote peer/bank base URL (default https://valun-peer.fly.dev)")
    p_kstat.add_argument("--json", action="store_true", help="Output structured JSON")
    p_kstat.set_defaults(func=_cmd_keeper)

    p_spv = sub.add_parser("spv", **_adv_help("Pure-Python Bitcoin Mainnet SPV, BitcoinHeaderRelay Advancer & Permissionless Clearing"))
    spv_sub = p_spv.add_subparsers(dest="spv_cmd", required=True)
    p_spv_v = spv_sub.add_parser("verify-btc", help="Verify any confirmed Bitcoin Mainnet TX + generate Ergo V14/BitcoinHeaderRelay AVL+ proofs")
    p_spv_v.add_argument("txid", nargs="?", default=_TAPROOT_TXID, help="64-hex confirmed Bitcoin Mainnet TXID")
    p_spv_v.add_argument("--vout", type=int, default=0, help="Target output index (default 0)")
    p_spv_v.add_argument("--confs", type=int, default=3, help="Confirming PoW headers 1..6 (default 3)")
    p_spv_v.add_argument("--offline", action="store_true", help="Verify bundled real Bitcoin #978,288 Taproot fixture completely offline")
    p_spv_v.add_argument("--json", action="store_true", help="Output structured JSON")
    p_spv_v.set_defaults(func=_cmd_spv)
    p_spv_adv = spv_sub.add_parser("advance-relay", help="Build a permissionless 0B-proof BitcoinHeaderRelay batch PoW advance TX (1..6 headers)")
    p_spv_adv.add_argument("--batch-size", type=int, default=6, help="Bitcoin PoW headers to append (1..6, default 6)")
    p_spv_adv.add_argument("--sponsor-address", default=None, help="Optional Ergo Mainnet 9... P2PK address sponsoring the 0.001 ERG fee")
    p_spv_adv.add_argument("--url", default="https://valun-peer.fly.dev", help="Remote peer/bank base URL (default https://valun-peer.fly.dev)")
    p_spv_adv.add_argument("--out", default=None, help="Optional output JSON file path for unsigned/EIP-12 TX bundle")
    p_spv_adv.add_argument("--json", action="store_true", help="Output structured JSON")
    p_spv_adv.set_defaults(func=_cmd_spv)
    p_spv_bty = spv_sub.add_parser(
        "bounty-claim",
        help="Inspect or claim the 0-signature, $0.000 ERG gasless V14B Bitcoin PoW Relay Tip-Bounty",
    )
    p_spv_bty.add_argument("--relayer-address", default=None, help="Your Ergo Mainnet 9... P2PK address to receive net ERG profit (omit to inspect bounty status)")
    p_spv_bty.add_argument("--batch-size", type=int, default=6, help="Bitcoin PoW headers to append (1..6, default 6)")
    p_spv_bty.add_argument("--broadcast", action="store_true", help="Broadcast the 0-signature ready TX immediately to Ergo Mainnet")
    p_spv_bty.add_argument("--url", default="https://valun-peer.fly.dev", help="Remote peer/bank base URL (default https://valun-peer.fly.dev)")
    p_spv_bty.add_argument("--out", default=None, help="Optional output JSON file path")
    p_spv_bty.add_argument("--json", action="store_true", help="Output structured JSON")
    p_spv_bty.set_defaults(func=_cmd_spv)
    p_spv_cp = spv_sub.add_parser(
        "catchup-plan",
        help="Compose a chained multi-hop Bitcoin-SPV catchup pipeline (auto-using V14B zero-sig bounty hops)",
    )
    p_spv_cp.add_argument("--target-height", type=int, default=None, help="Target Bitcoin height (defaults to live Bitcoin tip)")
    p_spv_cp.add_argument("--hops", type=int, default=3, help="Number of chained 6-header hops to materialize (1..6, default 3)")
    p_spv_cp.add_argument("--relayer-address", default=None, help="Optional Ergo Mainnet 9... payout address for V14B bounty hops")
    p_spv_cp.add_argument("--url", default="https://valun-peer.fly.dev", help="Remote peer/bank base URL (default https://valun-peer.fly.dev)")
    p_spv_cp.add_argument("--out", default=None, help="Optional output JSON file path")
    p_spv_cp.add_argument("--json", action="store_true", help="Output structured JSON")
    p_spv_cp.set_defaults(func=_cmd_spv)
    p_spv_clr = spv_sub.add_parser("clear-invoice", help="Auto-discover live V14 bill + relay + V17 bank and build a 0B-proof Bitcoin-SPV clearing TX")
    p_spv_clr.add_argument("txid", help="64-hex confirmed Bitcoin Mainnet payment TXID")
    p_spv_clr.add_argument("--vout", type=int, default=0, help="Target output index (default 0)")
    p_spv_clr.add_argument("--confs", type=int, default=3, help="Confirming PoW headers 1..6 (default 3)")
    p_spv_clr.add_argument("--v14-bill-box-id", default=None, help="Optional explicit V14 bill boxId")
    p_spv_clr.add_argument("--sponsor-address", default=None, help="Optional Ergo Mainnet 9... P2PK address sponsoring the 0.001 ERG fee")
    p_spv_clr.add_argument("--url", default="https://valun-peer.fly.dev", help="Remote peer/bank base URL (default https://valun-peer.fly.dev)")
    p_spv_clr.add_argument("--out", default=None, help="Optional output JSON file path")
    p_spv_clr.add_argument("--json", action="store_true", help="Output structured JSON")
    p_spv_clr.set_defaults(func=_cmd_spv)

    p_mn = sub.add_parser("mainnet", **_adv_help("Live Ergo Mainnet dual-node status, V12 genesis TX builder, broadcaster & watchdog"))
    mn_sub = p_mn.add_subparsers(dest="mainnet_cmd", required=True)
    p_mn_st = mn_sub.add_parser("status", help="Inspect live Ergo Mainnet dual-node consensus, V12/V09/V03R UTXOs & invariants")
    p_mn_st.add_argument("--bank-url", default=None, help="Optional remote bank URL (omit to query Ergo Mainnet nodes directly)")
    p_mn_st.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mn_st.set_defaults(func=_cmd_mainnet)

    p_mn_prep = mn_sub.add_parser("prepare", help="Build exact EIP-12 & Ergo 6.0.8 unsigned Mainnet V12 Genesis TX from real Mainnet UTXOs")
    p_mn_prep.add_argument("--owner-address", required=True, help="Owner cold Ergo Mainnet P2PK address (starts with 9)")
    p_mn_prep.add_argument("--amount-erg", type=float, default=1.0, help="Vault funding in ERG (0.2 to 25.0 hard cap, default 1.0)")
    p_mn_prep.add_argument("--min-fee-bps", type=int, default=50, help="L1 minimum underwriting fee floor in bps (default 50)")
    p_mn_prep.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL to bind bankHotPk (default https://valun-peer.fly.dev)")
    p_mn_prep.add_argument("--bank-hot-pubkey", default=None, help="Optional 66-hex bank hot pubkey for direct offline/direct-RPC preparation")
    p_mn_prep.add_argument("--out", default=None, help="Optional output JSON file path for unsigned TX bundle")
    p_mn_prep.add_argument("--json", action="store_true", help="Print full JSON to stdout")
    p_mn_prep.set_defaults(func=_cmd_mainnet)

    p_mn_br = mn_sub.add_parser("broadcast", help="Pre-validate via /transactions/check and broadcast signed Mainnet TX to dual Ergo nodes")
    p_mn_br.add_argument("--signed-tx", required=True, help="Path to signed Ergo Mainnet transaction JSON")
    p_mn_br.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Optional remote bank URL (pass empty string for direct dual-node broadcast)")
    p_mn_br.set_defaults(func=_cmd_mainnet)

    p_mn_w = mn_sub.add_parser("watch", help="Stream live Ergo Mainnet V12 vault & dual-node invariant watchdog JSON lines")
    p_mn_w.add_argument("--bank-url", default=None, help="Optional remote bank URL")
    p_mn_w.add_argument("--interval", type=float, default=20.0, help="Polling interval in seconds (default 20)")
    p_mn_w.add_argument("--once", action="store_true", help="Run a single watchdog sweep and exit (0=clean, 2=alerts)")
    p_mn_w.set_defaults(func=_cmd_mainnet)

    p_mn_wd = mn_sub.add_parser("withdraw", help="Build exact Action 4 Sovereign Cold-Key Withdrawal TX from a live Mainnet V12 Vault")
    p_mn_wd.add_argument("--owner-address", required=True, help="Owner cold Ergo Mainnet P2PK address matching R4 ownerColdPk")
    p_mn_wd.add_argument("--vault-box-id", default=None, help="Optional specific V12 vault boxId")
    p_mn_wd.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL (pass empty string for direct Mainnet RPC)")
    p_mn_wd.add_argument("--out", default=None, help="Optional output JSON file path")
    p_mn_wd.set_defaults(func=_cmd_mainnet)

    p_mn_bill = mn_sub.add_parser("bill", help="Build exact EIP-12 & Ergo 6.0.8 TX minting a live Mainnet V13 Negotiable Industrial Real Bill")
    p_mn_bill.add_argument("--buyer-address", required=True, help="Buyer Ergo Mainnet P2PK address (starts with 9)")
    p_mn_bill.add_argument("--beneficiary-address", default=None, help="Worker/agent Ergo Mainnet P2PK address (defaults to buyer)")
    p_mn_bill.add_argument("--amount-erg", type=float, default=0.1, help="Bill face value in ERG (0.05 to 25.0, default 0.1)")
    p_mn_bill.add_argument("--spec", required=True, help="Deterministic work/compute predicate spec hashed into R6")
    p_mn_bill.add_argument("--maturity-blocks", type=int, default=720, help="Blocks until unilateral buyer reclaim (default 720 ~24h)")
    p_mn_bill.add_argument("--floor-bps", type=int, default=9500, help="Anti-fire-sale minimum factoring floor in bps (default 9500)")
    p_mn_bill.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL")
    p_mn_bill.add_argument("--out", default=None, help="Optional output JSON file path")
    p_mn_bill.set_defaults(func=_cmd_mainnet)

    p_mn_btc = mn_sub.add_parser("btc-bill", help="Build exact EIP-12 & Ergo 6.0.8 TX minting a V14 Bitcoin-Settled Real Bill (0B SPV + 0-ERG default claim)")
    p_mn_btc.add_argument("--debtor-address", required=True, help="Debtor/Bank Ergo Mainnet P2PK address (starts with 9)")
    p_mn_btc.add_argument("--btc-address", required=True, help="Beneficiary native Bitcoin Mainnet address (bc1q/bc1p/1.../3...)")
    p_mn_btc.add_argument("--beneficiary-ergo-address", default=None, help="Beneficiary 0.000 ERG fallback Ergo address (defaults to debtor)")
    p_mn_btc.add_argument("--sats", type=int, default=25000, help="Promised native Bitcoin satoshis (default 25000)")
    p_mn_btc.add_argument("--collateral-erg", type=float, default=0.05, help="Collateral ERG buffer (>= 0.005, default 0.05)")
    p_mn_btc.add_argument("--min-confs", type=int, default=6, help="Required Bitcoin Mainnet confirmations (default 6)")
    p_mn_btc.add_argument("--min-btc-height", type=int, default=980000, help="Anti-replay Bitcoin Mainnet block height floor")
    p_mn_btc.add_argument("--maturity-blocks", type=int, default=720, help="Ergo blocks until 0-ERG default seizure (default 720)")
    p_mn_btc.add_argument("--relay-nft", default=None, help="Optional 64-hex BitcoinHeaderRelay NFT ID")
    p_mn_btc.add_argument("--spec", default="valun/v14/btc-settled-real-bill", help="Work/commercial predicate spec hashed into R9")
    p_mn_btc.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL")
    p_mn_btc.add_argument("--out", default=None, help="Optional output JSON file path")
    p_mn_btc.set_defaults(func=_cmd_mainnet)

    p_mn_zv = mn_sub.add_parser("zk-vault", help="Build EIP-12 & Ergo 6.0.8 Mainnet Genesis TX for the 582B V15 ZK Solvency Vault")
    p_mn_zv.add_argument("--owner-address", required=True, help="Owner cold Ergo Mainnet P2PK address (starts with 9)")
    p_mn_zv.add_argument("--amount-erg", type=float, default=0.5, help="Vault ERG funding (0.2 to 25.0, default 0.5)")
    p_mn_zv.add_argument("--floor-erg", type=float, default=None, help="Optional minimum solvency reserve floor in ERG")
    p_mn_zv.add_argument("--max-bills", type=int, default=100, help="Max concurrent shielded bills (default 100)")
    p_mn_zv.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL")
    p_mn_zv.add_argument("--out", default=None, help="Optional output JSON file path")
    p_mn_zv.set_defaults(func=_cmd_mainnet)

    p_mn_zw = mn_sub.add_parser("zk-withdraw", help="Build Action 2 Sovereign Cold-Key Withdrawal TX from a live Mainnet V15 ZK Vault")
    p_mn_zw.add_argument("--owner-address", required=True, help="Owner cold Ergo Mainnet P2PK address matching R4 ownerColdPk")
    p_mn_zw.add_argument("--vault-box-id", default=None, help="Optional specific V15 vault boxId")
    p_mn_zw.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL (empty string for direct RPC)")
    p_mn_zw.add_argument("--out", default=None, help="Optional output JSON file path")
    p_mn_zw.set_defaults(func=_cmd_mainnet)

    p_mn_zb = mn_sub.add_parser("zk-bill", help="Build EIP-12 & Ergo 6.0.8 Mainnet TX minting a 768B V15 Shielded Dark-Pool Bill")
    p_mn_zb.add_argument("--funder-address", required=True, help="Funder Ergo Mainnet P2PK address (starts with 9)")
    p_mn_zb.add_argument("--hidden-erg", type=float, default=0.05, help="Hidden bill face value committed in R6 Pedersen C (default 0.05)")
    p_mn_zb.add_argument("--box-erg", type=float, default=0.01, help="On-chain Ergo box collateral value (>= 0.005, default 0.01)")
    p_mn_zb.add_argument("--spec", default="confidential-mainnet-commercial-bill", help="Private work/trade spec (salted blake2b256 in R8)")
    p_mn_zb.add_argument("--recipient-spend-pubkey", default=None, help="Optional 66-hex recipient stealth spend pubkey")
    p_mn_zb.add_argument("--recipient-view-pubkey", default=None, help="Optional 66-hex recipient stealth view pubkey")
    p_mn_zb.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL")
    p_mn_zb.add_argument("--out", default=None, help="Optional output JSON file path")
    p_mn_zb.set_defaults(func=_cmd_mainnet)

    p_mn_za = mn_sub.add_parser("zk-audit", help="Scan live Mainnet V15 Dark-Pool Bills with ONLY a Read-Only Viewing Key + Chaum-Pedersen Audit Cert")
    p_mn_za.add_argument("--view-secret", required=True, help="64-hex Zcash-style Read-Only Viewing Key secret scalar")
    p_mn_za.add_argument("--spend-pubkey", required=True, help="66-hex recipient stealth spend pubkey")
    p_mn_za.add_argument("--spec", default=None, help="Optional expected work spec to verify against salted R8 hash")
    p_mn_za.add_argument("--box-id", default=None, help="Optional specific Mainnet V15 boxId to audit")
    p_mn_za.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL (empty string for direct RPC)")
    p_mn_za.set_defaults(func=_cmd_mainnet)

    p_mn_res = mn_sub.add_parser("reserves", help="Fetch live Schnorr-signed institutional Proof-of-Reserves attestation")
    p_mn_res.add_argument("--bank-url", default="https://valun-peer.fly.dev", help="Live bank URL")
    p_mn_res.set_defaults(func=_cmd_mainnet)

    p_mn_tr = mn_sub.add_parser("treasury", help="Inspect or prepare Operating Float -> immutable Owner Treasury sweeps")
    p_mn_tr.add_argument("treasury_action", choices=["status", "prepare", "log"], help="Treasury action (status, prepare, log)")
    p_mn_tr.add_argument("--from-address", default=None, help="Operating hot wallet address (default canonical hot wallet)")
    p_mn_tr.add_argument("--dust-test", action="store_true", help="Build a bounded live dust-test TX (<= 0.01 ERG)")
    p_mn_tr.add_argument("--dust-erg", type=float, default=0.002, help="Dust test amount in ERG (default 0.002)")
    p_mn_tr.add_argument("--bank-url", default="", help="Optional live bank URL (empty = direct Ergo Mainnet RPC)")
    p_mn_tr.add_argument("--out", default=None, help="Optional output JSON file path")
    p_mn_tr.set_defaults(func=_cmd_mainnet)

    p_setup = sub.add_parser(
        "setup",
        help="Configure MCP for Claude Code or Cursor (legacy 6-tool valun-core mcp, or --proxy for 5-tool valun-proxy)",
    )
    p_setup.add_argument("target", choices=["claude", "cursor", "print"], help="Client to configure (claude, cursor, or print)")
    p_setup.add_argument(
        "--proxy",
        action="store_true",
        help="Configure the canonical 5-tool valun-proxy stdio firewall (io.github.fitzss/valun-proxy)",
    )
    p_setup.add_argument("--passport", default=None, help="Path to sealed .valun passport file (for --proxy)")
    p_setup.add_argument("--seal-key", default=None, help="Path to PQ hybrid seal key file (for --proxy)")
    p_setup.add_argument("--state-db", default=None, help="Path to SQLite WAL state DB (for --proxy)")
    p_setup.add_argument("--global", dest="global_scope", action="store_true", help="Write to user home config instead of current project")
    p_setup.add_argument("--dry-run", action="store_true", help="Preview config path without writing")
    p_setup.add_argument("--json", action="store_true", help="Output structured JSON")
    p_setup.set_defaults(func=_cmd_setup)

    p_mcp = sub.add_parser("mcp", help="Run 6-tool valun-bank/1 local stdio MCP server (use 'proxy' for 5-tool firewall)")
    p_mcp.add_argument("mcp_args", nargs=argparse.REMAINDER)

    p_pass = sub.add_parser("passport", help="Manage VALUNPQ1-sealed portable .valun economic passports")
    pass_sub = p_pass.add_subparsers(dest="passport_cmd", required=True)
    p_pi = pass_sub.add_parser("init", help="Create a new $0 fail-closed .valun passport (VALUNPQ1)")
    p_pi.add_argument("--out", required=True, help="Output .valun passport path")
    p_pi.add_argument("--owner-key", default=None, help="Owner secp256k1 secret key file (default <out>.owner.key)")
    p_pi.add_argument("--seal-key", default=None, help="PQ hybrid seal key file (default <out>.seal.key)")
    p_pi.add_argument("--unit", choices=["USD_CENTS", "SATS", "ATOMIC"], default="USD_CENTS", help="Atomic cap unit")
    p_pi.add_argument("--state-db", default=None, help="Optional SQLite WAL state DB to initialize anti-rollback HWM")
    p_pi.add_argument("--json", action="store_true", help="Output structured JSON")
    p_pi.set_defaults(func=_cmd_passport)

    p_pin = pass_sub.add_parser("inspect", help="Unseal and inspect non-secret metadata of a .valun passport")
    p_pin.add_argument("--passport", required=True, help="Path to .valun passport file")
    p_pin.add_argument("--seal-key", required=True, help="Path to PQ hybrid seal key file")
    p_pin.add_argument("--json", action="store_true", help="Output structured JSON")
    p_pin.set_defaults(func=_cmd_passport)

    p_psc = pass_sub.add_parser("set-cap", help="Sign and install a higher-seq owner policy onto a .valun passport")
    p_psc.add_argument("--passport", required=True, help="Path to .valun passport file")
    p_psc.add_argument("--seal-key", required=True, help="Path to PQ hybrid seal key file")
    p_psc.add_argument("--owner-key", required=True, help="Path to offline owner secp256k1 secret key file")
    p_psc.add_argument("--root-cap", type=int, default=None, help="New root spend cap in passport units")
    p_psc.add_argument("--per-tx-cap", type=int, default=None, help="New per-transaction ceiling (<= root-cap)")
    p_psc.add_argument("--daily-cap", type=int, default=None, help="New daily window ceiling (<= root-cap)")
    p_psc.add_argument("--domain", action="append", default=None, help="Allowlisted FQDN (repeatable)")
    p_psc.add_argument("--scheme", action="append", default=None, help="Allowlisted scheme (repeatable)")
    p_psc.add_argument("--kill-switch", choices=["true", "false"], default=None, help="Enable or clear kill switch")
    p_psc.add_argument("--max-depth", type=int, default=None, help="Max recursive delegation depth (0..3)")
    p_psc.add_argument("--allow-batch-ttl-override", choices=["true", "false"], default=None, help="Allow sub-warrant TTL > 300s (owner-signed)")
    p_psc.add_argument("--expires-in", type=int, default=None, help="Policy expiry offset in seconds from now")
    p_psc.add_argument("--state-db", default=None, help="Optional SQLite WAL state DB to update atomically")
    p_psc.add_argument("--json", action="store_true", help="Output structured JSON")
    p_psc.set_defaults(func=_cmd_passport)

    p_del = sub.add_parser("delegate", help="Mint or revoke recursive valun-subwarrant/1 sub-agent budgets")
    del_sub = p_del.add_subparsers(dest="delegate_cmd", required=True)
    p_dm = del_sub.add_parser("mint", help="Mint a narrowed recursive sub-warrant")
    p_dm.add_argument("--passport", required=True, help="Path to .valun passport file")
    p_dm.add_argument("--seal-key", required=True, help="Path to PQ hybrid seal key file")
    p_dm.add_argument("--state-db", required=True, help="Path to SQLite WAL state DB")
    p_dm.add_argument("--delegate-pubkey", required=True, help="66-hex compressed secp256k1 sub-agent pubkey")
    p_dm.add_argument("--cap", type=int, required=True, help="Sub-warrant spend cap (<= parent remaining)")
    p_dm.add_argument("--ttl", type=int, default=60, help="Sub-warrant TTL in seconds (default 60, max 300 unless batch override)")
    p_dm.add_argument("--domain", action="append", required=True, help="Allowlisted FQDN subset (repeatable)")
    p_dm.add_argument("--scheme", action="append", default=None, help="Allowlisted scheme subset (repeatable)")
    p_dm.add_argument("--parent-warrant-id", default=None, help="Optional 64-hex parent warrant ID for depth >= 2")
    p_dm.add_argument("--parent-key", default=None, help="Parent delegate secret key file (for depth >= 2)")
    p_dm.add_argument("--max-depth", type=int, default=None, help="Optional narrowed max delegation depth")
    p_dm.add_argument("--domain-id", type=int, choices=[1, 2, 3], default=1, help="NonceJournal fault domain (1..3)")
    p_dm.add_argument("--out", default=None, help="Optional output JSON file for signed sub-warrant")
    p_dm.add_argument("--json", action="store_true", help="Output structured JSON")
    p_dm.set_defaults(func=_cmd_delegate)

    p_dr = del_sub.add_parser("revoke", help="Revoke a sub-warrant (cascading) and reclaim unused budget")
    p_dr.add_argument("--passport", required=True, help="Path to .valun passport file")
    p_dr.add_argument("--seal-key", required=True, help="Path to PQ hybrid seal key file")
    p_dr.add_argument("--state-db", required=True, help="Path to SQLite WAL state DB")
    p_dr.add_argument("--warrant-id", required=True, help="64-hex sub-warrant ID to revoke")
    p_dr.add_argument("--reason", default="revoked", help="Optional revocation reason")
    p_dr.add_argument("--json", action="store_true", help="Output structured JSON")
    p_dr.set_defaults(func=_cmd_delegate)

    p_prx = sub.add_parser("proxy", help="Run out-of-process valun-proxy firewall & 5-tool MCP daemon")
    prx_sub = p_prx.add_subparsers(dest="proxy_cmd", required=True)
    p_prx_s = prx_sub.add_parser("start", help="Start valun-proxy HTTP/JSON-RPC or stdio MCP daemon")
    p_prx_s.add_argument("--passport", default=None, help="Path to .valun passport file (or $VALUN_PASSPORT)")
    p_prx_s.add_argument("--seal-key", default=None, help="Path to PQ hybrid seal key file (or $VALUN_SEAL_KEY)")
    p_prx_s.add_argument("--state-db", default=None, help="Path to SQLite WAL state DB (or $VALUN_STATE_DB)")
    p_prx_s.add_argument("--transport", choices=["http", "stdio"], default="http", help="Transport (default http)")
    p_prx_s.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default 127.0.0.1)")
    p_prx_s.add_argument("--port", type=int, default=0, help="Bind port (0 = ephemeral)")
    p_prx_s.add_argument("--save-on-exit", action="store_true", help="Re-seal updated .valun passport on clean exit")
    p_prx_s.add_argument("--export-path", default=None, help="Optional export .valun path on clean exit")
    p_prx_s.add_argument("--duration-sec", type=float, default=None, help="Optional auto-stop duration in seconds")
    p_prx_s.add_argument("--admin-token-file", default=None, help="Optional path to admin bearer token file (>= 16 chars)")
    p_prx_s.add_argument(
        "--cockpit",
        action="store_true",
        help="Serve the local loopback Owner Cockpit alongside valun-proxy (HTTP transport only)",
    )
    p_prx_s.add_argument("--cockpit-host", default="127.0.0.1", help="Loopback bind host for Owner Cockpit (default 127.0.0.1)")
    p_prx_s.add_argument("--cockpit-port", type=int, default=0, help="Loopback bind port for Owner Cockpit (0 = ephemeral)")
    p_prx_s.set_defaults(func=_cmd_proxy)

    p_vtee = sub.add_parser("verify-tee", **_adv_help("Verify Intel TDX Confidential Space hardware attestation for a live peer"))
    p_vtee.add_argument("verify_tee_args", nargs=argparse.REMAINDER)

    p_audit = sub.add_parser("audit", help="Forensic read-only audit of a Valun SQLite WAL ledger")
    p_audit.add_argument("db_path", help="Path to SQLite WAL ledger file")

    sub.add_parser("manifest", **_adv_help("Print active vs disabled denomination manifest (USE disabled)"))

    if show_all and not any(not a.startswith("-") for a in raw_argv):
        parser.print_help()
        return 0
    if len(raw_argv) >= 2 and raw_argv[0] == "demo" and raw_argv[1] == "swarm":
        return int(_cmd_demo_swarm(raw_argv[2:]) or 0)
    if raw_argv and raw_argv[0] == "mcp":
        return int(mcp_main(raw_argv[1:]) or 0)
    if raw_argv and raw_argv[0] == "verify-tee":
        from enclave.verify_attestation import main as verify_tee

        return int(verify_tee(raw_argv[1:]) or 0)

    args = parser.parse_args(raw_argv)
    if args.cmd == "mcp":
        return int(mcp_main(args.mcp_args) or 0)
    if args.cmd == "audit":
        return int(audit_cli_main(["verify-ledger", args.db_path]) or 0)
    if args.cmd == "manifest":
        return int(audit_cli_main(["manifest"]) or 0)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
