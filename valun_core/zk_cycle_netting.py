"""Valun V18: Zero-Knowledge Multilateral Cycle Netting Engine (Pure Python 3.12+, Zero External Deps).

Models the multilateral debt-compression equations checked by Ergo 6.0.8
L1 Sigma consensus (`contracts/v18_zk_cycle_netting.es`):
  - A cycle has 3 <= K <= 16 parties. A positive hidden delta reduces every obligation.
    The off-chain transcript is independent of transaction admission. Ten or more
    surviving outputs exceed the 6.0.8 default relay size with binary Range64.
    Always measure the signed transaction, including collateral returns and fees.
  - Uses the same algebra as the covenant, with separate off-chain proof encoding:
      L1 additionally requires creditor transaction signatures and a delta floor
      of max(1000, all R7(3) values); this transcript proves positive delta only.
      * NUMS secondary generator `H   = 024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53`
      * Exact negation          `-H   = 034afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53`
      * Strict `Delta >= 1` proof via 64-bit CDS Sigma Range Proof (`Range64`) on `C_delta + (-H)`
      * Surviving residual non-negativity (`v_i' >= 0`) via 64-bit CDS Sigma Range Proof (`Range64`) on `C_out_i`
      * Single shared `C_delta` binding across all `K` edges via homomorphic Pedersen conservation
        (`C_in_i == C_delta + C_out_i + deltaR_i` for surviving, `C_in_i == C_delta + deltaR_i` for
        100% wipeout) + Schnorr proof of knowledge of `delta_r_i`.
      * Simple closed Hamiltonian cycle topology (`debtor_i != creditor_i`, `creditor_i == debtor_{(i+1)%K}`,
        pairwise distinct `debtor_i` and `billId32`).
"""

from __future__ import annotations

import copy
import json
import pathlib
import struct
import time
from typing import Any, Sequence

from .cbor import blake2b256
from .schnorr import (
    KeyPair,
    N,
    _point_add,
    decode_point,
    encode_point,
    schnorr_verify,
    validate_pubkey,
)
from .zk_privacy import H_POINT, NUMS_H_HEX, _point_neg, _rand_scalar, verify_nums_h
from .zk_range_and_clearing import (
    _from_jac,
    _j_add,
    _to_jac,
    fast_pedersen_commit,
    prove_pedersen_range64,
    verify_pedersen_range64,
)

V18_CYCLE_NETTING_SCHEMA = "valun-v18-zk-cycle-netting/1"
V18_COVENANT_FILENAME = "v18_zk_cycle_netting.es"
V18_VM_PROOFS_FILENAME = "V18_CYCLE_NETTING_VM_PROOFS.json"
V18_MIN_CYCLE_K = 3
V18_MAX_CYCLE_K = 16
# The measured v1 tree uses a separate binary Range64 per survivor plus one
# for delta. Even ignoring headers, fees and the sponsor, ten residuals need
# 11 * (64 * 33 + 64 * 88) + 10 * 1624 bytes, above the jar's 96 KiB policy.
V18_MAX_RELAY_SURVIVORS = 9
V18_RANGE_BITS = 64

NEG_H_POINT = _point_neg(H_POINT)
assert NEG_H_POINT is not None
NEG_H_BYTES = encode_point(NEG_H_POINT)
NEG_H_HEX = NEG_H_BYTES.hex()

V18_DELTA_RANGE_DOMAIN = b"valun/v18/cycle-delta-minus1-range64/1"
V18_RESIDUAL_RANGE_DOMAIN = b"valun/v18/cycle-residual-range64/1"
V18_EDGE_CONSERVATION_DOMAIN = b"valun/v18/cycle-edge-conservation/1"
V18_DEFAULT_AUTH_TOKEN_ID_HEX = blake2b256(b"valun-v18-syndicate-auth-token-id").hex()


def _deterministic_scalar(seed: bytes, label: str) -> int:
    for ctr in range(256):
        s = int.from_bytes(blake2b256(seed + b":" + label.encode("ascii") + bytes([ctr])), "big") % N
        if 1 <= s < N:
            return s
    raise RuntimeError("failed to derive deterministic non-zero scalar")


def _resolve_stealth_tag(raw_edge: dict[str, Any], role: str) -> bytes:
    tag_hex = raw_edge.get(f"{role}_tag_hex")
    if isinstance(tag_hex, str) and tag_hex.strip():
        tag_bytes = bytes.fromhex(tag_hex.strip())
        validate_pubkey(tag_bytes)
        return tag_bytes
    handle = str(raw_edge.get(role) or "").strip()
    if not handle:
        raise ValueError(f"missing {role} or {role}_tag_hex")
    return KeyPair.from_seed(f"valun/v18/stealth-tag/{handle}".encode("utf-8")).pubkey


def _edge_conservation_message(
    *,
    cycle_id_bytes: bytes,
    edge_index: int,
    bill_id32: bytes,
    debtor_tag33: bytes,
    creditor_tag33: bytes,
    c_in33: bytes,
    c_delta33: bytes,
    c_out33: bytes | None,
    delta_r_pt33: bytes,
) -> bytes:
    out_part = c_out33 if c_out33 is not None else b"EXTINGUISHED"
    return blake2b256(
        V18_EDGE_CONSERVATION_DOMAIN
        + cycle_id_bytes
        + struct.pack(">I", edge_index)
        + bill_id32
        + debtor_tag33
        + creditor_tag33
        + c_in33
        + c_delta33
        + out_part
        + delta_r_pt33
    )


def load_v18_covenant_metadata() -> dict[str, Any]:
    """Load compiled V18 covenant metadata and Ergo 6.0.8 VM proof attestation from package_data or contracts."""
    pkg_dir = pathlib.Path(__file__).resolve().parent / "package_data"
    contracts_dir = pathlib.Path(__file__).resolve().parent.parent / "contracts"

    manifest_entry: dict[str, Any] = {}
    for base in (pkg_dir, contracts_dir):
        mpath = base / "COMPILED_MANIFEST.json"
        if mpath.exists():
            data = json.loads(mpath.read_text(encoding="utf-8"))
            entry = (data.get("contracts") or {}).get(V18_COVENANT_FILENAME)
            if isinstance(entry, dict):
                manifest_entry = {
                    "file": entry.get("file", V18_COVENANT_FILENAME),
                    "ergo_tree_bytes": int(entry.get("ergo_tree_bytes", 0)),
                    "ergo_tree_blake2b256": str(entry.get("ergo_tree_blake2b256", "")),
                    "p2s_address": str(entry.get("p2s_address", "")),
                    "source_sha256": str(entry.get("source_sha256", "")),
                }
                break

    vm_summary: dict[str, Any] = {}
    for base in (pkg_dir, contracts_dir):
        vpath = base / V18_VM_PROOFS_FILENAME
        if vpath.exists():
            vdata = json.loads(vpath.read_text(encoding="utf-8"))
            vm_summary = {
                "schema": str(vdata.get("schema", "")),
                "compiler": str(vdata.get("compiler", "")),
                "range_bit_width": int(vdata.get("range_bit_width", V18_RANGE_BITS)),
                "cases_passed": int(vdata.get("cases_passed", 0)),
                "cases_total": int(vdata.get("cases_total", 0)),
                "positive_cases": int(vdata.get("positive_cases", 0)),
                "adversarial_rejections": int(vdata.get("adversarial_rejections", 0)),
                "combined_vm": vdata.get("combined_vm", {}),
            }
            break

    return {
        "covenant": manifest_entry,
        "vm_proofs": vm_summary,
    }


def prove_v18_blind_cycle_netting(
    edges: Sequence[dict[str, Any]],
    *,
    delta: int | None = None,
    unit_scale: int = 1,
    bit_length: int = V18_RANGE_BITS,
    auth_token_id_hex: str | None = None,
    cycle_id: str | None = None,
    seed: bytes | None = None,
) -> dict[str, Any]:
    """Generate a V18 Zero-Knowledge Multilateral Cycle Netting proof over `3 <= K <= 16` hidden obligations.

    Proves in 100% Zero Knowledge (ZERO bilateral invoice amounts or plaintext identities in proof):
      1. Closed simple Hamiltonian cycle `A -> B -> ... -> A` with `3 <= K <= 16`, no self-loops,
         pairwise distinct blinded 33B stealth debtor tags, and pairwise distinct 32B `billId`s.
      2. Strict `Delta >= 1` via 64-bit CDS Sigma Range Proof (`Range64`) on `C_delta + (-H)`.
      3. Single shared `C_delta` subtracted atomically from ALL `K` edges:
           - Surviving edge (`v_i > Delta`): `C_in_i == C_delta + C_out_i + deltaR_i`, Schnorr PoK(`delta_r_i`),
             and `Range64(C_out_i)` proving `0 <= v_i' < 2^bit_length`.
           - Extinguished edge (`v_i == Delta`): `C_in_i == C_delta + deltaR_i` and Schnorr PoK(`delta_r_i`),
             burning its `authTokenId` and releasing collateral to immutable `collateralReturnPropHash32`.
    """
    if not verify_nums_h():
        raise RuntimeError("NUMS generator H self-check failed")
    k = len(edges)
    if not (V18_MIN_CYCLE_K <= k <= V18_MAX_CYCLE_K):
        raise ValueError(f"V18 cycle netting requires {V18_MIN_CYCLE_K} <= K <= {V18_MAX_CYCLE_K}, got {k}")
    if unit_scale < 1:
        raise ValueError("unit_scale must be >= 1")
    if not (1 <= bit_length <= 64):
        raise ValueError("bit_length must be 1..64")

    t0 = time.perf_counter()
    auth_hex = (auth_token_id_hex or V18_DEFAULT_AUTH_TOKEN_ID_HEX).strip().lower()
    if len(bytes.fromhex(auth_hex)) != 32:
        raise ValueError("auth_token_id_hex must be 32-byte hex")

    parsed: list[dict[str, Any]] = []
    seen_debtors: set[bytes] = set()
    seen_bills: set[bytes] = set()

    for idx, raw in enumerate(edges):
        deb33 = _resolve_stealth_tag(raw, "debtor")
        cred33 = _resolve_stealth_tag(raw, "creditor")
        if deb33 == cred33:
            raise ValueError(f"self-loop obligation rejected at edge {idx}")
        if deb33 in seen_debtors:
            raise ValueError(f"duplicate debtor tag rejected at edge {idx}")
        seen_debtors.add(deb33)

        raw_amt = raw.get("amount", raw.get("amount_usd_cents", raw.get("amount_nanoerg", raw.get("amount_units"))))
        if raw_amt is None:
            raise ValueError(f"missing amount at edge {idx}")
        amt_raw = int(raw_amt)
        if amt_raw <= 0 or (amt_raw % unit_scale) != 0:
            raise ValueError(f"edge {idx} amount {amt_raw} must be positive multiple of unit_scale={unit_scale}")
        q_amt = amt_raw // unit_scale
        max_q = min(1 << bit_length, 1 << 63)
        if q_amt >= max_q:
            raise ValueError(f"edge {idx} quantized amount {q_amt} exceeds signed ErgoScript max {max_q}")

        if isinstance(raw.get("bill_id_hex"), str) and raw["bill_id_hex"].strip():
            bill_id32 = bytes.fromhex(raw["bill_id_hex"].strip())
            if len(bill_id32) != 32:
                raise ValueError(f"edge {idx} bill_id_hex must be 32 bytes")
        else:
            bill_id32 = blake2b256(
                b"valun/v18/bill-id/1:" + idx.to_bytes(2, "big") + deb33 + cred33 + (seed or b"")
            )
        if bill_id32 in seen_bills:
            raise ValueError(f"duplicate bill_id32 rejected at edge {idx}")
        seen_bills.add(bill_id32)

        if isinstance(raw.get("salted_spec_hash_hex"), str) and raw["salted_spec_hash_hex"].strip():
            spec_hash32 = bytes.fromhex(raw["salted_spec_hash_hex"].strip())
            if len(spec_hash32) != 32:
                raise ValueError(f"edge {idx} salted_spec_hash_hex must be 32 bytes")
        else:
            spec_str = str(raw.get("work_spec") or f"v18-blind-obligation-{idx}")
            spec_hash32 = blake2b256(b"valun/v18/salted-spec/1:" + bill_id32 + spec_str.encode("utf-8"))

        if isinstance(raw.get("collateral_return_prop_hash_hex"), str) and raw["collateral_return_prop_hash_hex"].strip():
            ret_hash32 = bytes.fromhex(raw["collateral_return_prop_hash_hex"].strip())
            if len(ret_hash32) != 32:
                raise ValueError(f"edge {idx} collateral_return_prop_hash_hex must be 32 bytes")
        else:
            ret_hash32 = blake2b256(b"\x00\x08\xcd" + deb33)

        r_in_opt = raw.get("blinding_in")
        if r_in_opt is not None:
            r_in = int(r_in_opt) % N
            if r_in == 0:
                raise ValueError(f"edge {idx} blinding_in must be non-zero mod N")
        elif seed is not None:
            r_in = _deterministic_scalar(seed, f"r_in:{idx}")
        else:
            r_in = _rand_scalar()

        parsed.append(
            {
                "idx": idx,
                "debtor_tag33": deb33,
                "creditor_tag33": cred33,
                "q_amount": q_amt,
                "bill_id32": bill_id32,
                "spec_hash32": spec_hash32,
                "ret_hash32": ret_hash32,
                "r_in": r_in,
                "cycle_count_in": int(raw.get("cycle_count", 0)),
            }
        )

    # Verify closed cycle topology: creditor_i == debtor_{(i+1) % K}
    for i in range(k):
        nxt = (i + 1) % k
        if parsed[i]["creditor_tag33"] != parsed[nxt]["debtor_tag33"]:
            raise ValueError(f"cycle not closed between edge {i} creditor and edge {nxt} debtor")

    min_q = min(e["q_amount"] for e in parsed)
    if delta is None:
        q_delta = min_q
    else:
        raw_d = int(delta)
        if raw_d <= 0 or (raw_d % unit_scale) != 0:
            raise ValueError(f"delta ({raw_d}) must be a positive multiple of unit_scale={unit_scale}")
        q_delta = raw_d // unit_scale
    if not (1 <= q_delta <= min_q):
        raise ValueError(f"quantized delta {q_delta} outside valid cycle range [1, {min_q}]")

    cid_str = cycle_id or blake2b256(b"valun/v18/cycle-id/1:" + b"".join(e["bill_id32"] for e in parsed)).hex()[:32]
    cid_bytes = cid_str.encode("ascii")

    # Shared C_delta = q_delta * H + r_delta * G; prove Range64 on C_delta + (-H) == (q_delta - 1)*H + r_delta*G!
    r_delta = _deterministic_scalar(seed, "r_delta") if seed is not None else _rand_scalar()
    c_delta_bytes, _ = fast_pedersen_commit(q_delta, r_delta)
    c_delta_minus_1_pt = _point_add(decode_point(c_delta_bytes), NEG_H_POINT)
    if c_delta_minus_1_pt is None:
        raise RuntimeError("degenerate C_delta + (-H) at infinity")
    delta_minus_1_rp = prove_pedersen_range64(
        value=q_delta - 1,
        blinding=r_delta,
        bit_length=bit_length,
        context_tag=V18_DELTA_RANGE_DOMAIN,
    )
    assert delta_minus_1_rp["commitment_hex"] == encode_point(c_delta_minus_1_pt).hex()

    edge_proofs: list[dict[str, Any]] = []
    surviving_count = 0
    extinguished_count = 0

    for item in parsed:
        i = item["idx"]
        q_in = item["q_amount"]
        r_in = item["r_in"]
        c_in_bytes, _ = fast_pedersen_commit(q_in, r_in)
        q_res = q_in - q_delta

        if q_res > 0:
            surviving_count += 1
            r_out = _deterministic_scalar(seed, f"r_out:{i}") if seed is not None else _rand_scalar()
            dr = (r_in - r_delta - r_out) % N
            if dr == 0:
                r_out = (r_out + 1) % N or 1
                dr = (r_in - r_delta - r_out) % N
            res_rp = prove_pedersen_range64(
                value=q_res,
                blinding=r_out,
                bit_length=bit_length,
                context_tag=V18_RESIDUAL_RANGE_DOMAIN,
            )
            c_out_bytes: bytes | None = bytes.fromhex(res_rp["commitment_hex"])
            status = "surviving"
            cycle_count_out = item["cycle_count_in"] + 1
        else:
            extinguished_count += 1
            dr = (r_in - r_delta) % N
            if dr == 0:
                raise RuntimeError(f"degenerate zero delta_r on extinguished edge {i}; resample r_delta")
            res_rp = None
            c_out_bytes = None
            status = "extinguished"
            cycle_count_out = item["cycle_count_in"] + 1

        dr_kp = KeyPair.from_secret(dr.to_bytes(32, "big"))
        msg = _edge_conservation_message(
            cycle_id_bytes=cid_bytes,
            edge_index=i,
            bill_id32=item["bill_id32"],
            debtor_tag33=item["debtor_tag33"],
            creditor_tag33=item["creditor_tag33"],
            c_in33=c_in_bytes,
            c_delta33=c_delta_bytes,
            c_out33=c_out_bytes,
            delta_r_pt33=dr_kp.pubkey,
        )
        sig65 = dr_kp.sign(msg)

        edge_proofs.append(
            {
                "edge_index": i,
                "status": status,
                "bill_id_hex": item["bill_id32"].hex(),
                "salted_spec_hash_hex": item["spec_hash32"].hex(),
                "collateral_return_prop_hash_hex": item["ret_hash32"].hex(),
                "debtor_tag_hex": item["debtor_tag33"].hex(),
                "creditor_tag_hex": item["creditor_tag33"].hex(),
                "cycle_count_in": item["cycle_count_in"],
                "cycle_count_out": cycle_count_out,
                "c_in_hex": c_in_bytes.hex(),
                "c_out_hex": c_out_bytes.hex() if c_out_bytes is not None else None,
                "delta_r_point_hex": dr_kp.pubkey.hex(),
                "conservation_sig_hex": sig65.hex(),
                "residual_range_proof": res_rp,
            }
        )

    cov_meta = load_v18_covenant_metadata()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": V18_CYCLE_NETTING_SCHEMA,
        "cycle_id": cid_str,
        "nums_h_hex": NUMS_H_HEX,
        "neg_h_hex": NEG_H_HEX,
        "bit_length": bit_length,
        "unit_scale": unit_scale,
        "edges_count": k,
        "surviving_count": surviving_count,
        "extinguished_count": extinguished_count,
        "bilateral_amounts_disclosed": 0,
        "counterparty_addresses_disclosed": 0,
        "base_money_moved": 0,
        "c_delta_hex": c_delta_bytes.hex(),
        "delta_minus_1_range_proof": delta_minus_1_rp,
        "edges": edge_proofs,
        "l1_covenant_binding": {
            "covenant_file": V18_COVENANT_FILENAME,
            "ergo_tree_bytes": cov_meta["covenant"].get("ergo_tree_bytes", 0),
            "ergo_tree_blake2b256": cov_meta["covenant"].get("ergo_tree_blake2b256", ""),
            "p2s_address": cov_meta["covenant"].get("p2s_address", ""),
            "auth_token_id_hex": auth_hex,
            "auth_tokens_in": k,
            "auth_tokens_out": surviving_count,
            "auth_tokens_burned": extinguished_count,
            "ergo_l1_atomic_tx_count": 1 if surviving_count <= V18_MAX_RELAY_SURVIVORS else None,
            "exceeds_relay_size_floor": surviving_count > V18_MAX_RELAY_SURVIVORS,
            "range_bit_width": bit_length,
        },
        "prove_ms": elapsed_ms,
    }


def verify_v18_blind_cycle_netting_detailed(proof: dict[str, Any]) -> dict[str, Any]:
    """Statelessly verify a V18 Zero-Knowledge Multilateral Cycle Netting proof with exact diagnostic reason."""
    t0 = time.perf_counter()
    try:
        if not isinstance(proof, dict):
            return {"valid": False, "reason": "proof_not_dict"}
        if str(proof.get("schema", "")) != V18_CYCLE_NETTING_SCHEMA:
            return {"valid": False, "reason": "invalid_schema"}
        if str(proof.get("nums_h_hex", "")).lower() != NUMS_H_HEX:
            return {"valid": False, "reason": "nums_h_mismatch"}
        if str(proof.get("neg_h_hex", "")).lower() != NEG_H_HEX:
            return {"valid": False, "reason": "neg_h_mismatch"}
        bit_length = int(proof["bit_length"])
        if not (1 <= bit_length <= 64):
            return {"valid": False, "reason": "invalid_bit_length"}
        unit_scale = int(proof["unit_scale"])
        if unit_scale < 1:
            return {"valid": False, "reason": "invalid_unit_scale"}
        if int(proof.get("bilateral_amounts_disclosed", -1)) != 0:
            return {"valid": False, "reason": "unexpected_bilateral_disclosure"}
        if int(proof.get("base_money_moved", -1)) != 0:
            return {"valid": False, "reason": "nonzero_base_money_moved"}

        edges = proof.get("edges")
        if not isinstance(edges, list):
            return {"valid": False, "reason": "missing_edges"}
        k = len(edges)
        if not (V18_MIN_CYCLE_K <= k <= V18_MAX_CYCLE_K):
            return {"valid": False, "reason": f"invalid_cycle_length_{k}"}
        if int(proof.get("edges_count", -1)) != k:
            return {"valid": False, "reason": "edges_count_mismatch"}

        cycle_id_str = str(proof.get("cycle_id") or "")
        if not cycle_id_str:
            return {"valid": False, "reason": "missing_cycle_id"}
        cid_bytes = cycle_id_str.encode("ascii")

        c_delta_bytes = bytes.fromhex(str(proof["c_delta_hex"]))
        c_delta_pt = decode_point(c_delta_bytes)
        c_delta_j = _to_jac(c_delta_pt)

        # 1. Verify strict Delta >= 1: Range64 on C_delta + (-H)
        c_delta_minus_1_pt = _point_add(c_delta_pt, NEG_H_POINT)
        if c_delta_minus_1_pt is None:
            return {"valid": False, "reason": "degenerate_delta_minus_1_point"}
        c_delta_minus_1_hex = encode_point(c_delta_minus_1_pt).hex()

        delta_rp = proof.get("delta_minus_1_range_proof")
        if not isinstance(delta_rp, dict):
            return {"valid": False, "reason": "missing_delta_minus_1_range_proof"}
        if str(delta_rp.get("commitment_hex", "")).lower() != c_delta_minus_1_hex:
            return {"valid": False, "reason": "delta_minus_1_commitment_mismatch"}
        if int(delta_rp.get("bit_length", 0)) != bit_length:
            return {"valid": False, "reason": "delta_range_bit_length_mismatch"}
        if str(delta_rp.get("nums_h_hex", "")).lower() != NUMS_H_HEX:
            return {"valid": False, "reason": "delta_range_nums_h_mismatch"}
        if str(delta_rp.get("context_tag_hex", "")).lower() != V18_DELTA_RANGE_DOMAIN.hex():
            return {"valid": False, "reason": "delta_range_domain_mismatch"}
        if not verify_pedersen_range64(delta_rp):
            return {"valid": False, "reason": "invalid_delta_minus_1_range64_proof"}

        # 2. Validate closed Hamiltonian cycle topology & pairwise distinctness
        debtors: list[bytes] = []
        creditors: list[bytes] = []
        bill_ids: list[bytes] = []
        seen_debtors: set[bytes] = set()
        seen_bills: set[bytes] = set()

        for i, ep in enumerate(edges):
            if not isinstance(ep, dict):
                return {"valid": False, "reason": f"invalid_edge_obj_{i}"}
            if int(ep.get("edge_index", -1)) != i:
                return {"valid": False, "reason": f"edge_index_mismatch_{i}"}
            deb33 = bytes.fromhex(str(ep["debtor_tag_hex"]))
            cred33 = bytes.fromhex(str(ep["creditor_tag_hex"]))
            validate_pubkey(deb33)
            validate_pubkey(cred33)
            if deb33 == cred33:
                return {"valid": False, "reason": f"self_loop_rejected_edge_{i}"}
            if deb33 in seen_debtors:
                return {"valid": False, "reason": f"duplicate_debtor_node_edge_{i}"}
            seen_debtors.add(deb33)

            bill32 = bytes.fromhex(str(ep["bill_id_hex"]))
            if len(bill32) != 32:
                return {"valid": False, "reason": f"invalid_bill_id_len_edge_{i}"}
            if bill32 in seen_bills:
                return {"valid": False, "reason": f"duplicate_bill_id_replay_edge_{i}"}
            seen_bills.add(bill32)

            debtors.append(deb33)
            creditors.append(cred33)
            bill_ids.append(bill32)

        for i in range(k):
            nxt = (i + 1) % k
            if creditors[i] != debtors[nxt]:
                return {"valid": False, "reason": f"broken_cycle_closure_edge_{i}_to_{nxt}"}

        # 3. Verify EVERY edge against the SINGLE shared C_delta + Schnorr PoK(deltaR_i) + Range64(C_out_i)
        surviving = 0
        extinguished = 0
        range_verified = 1  # delta_minus_1_range_proof already verified

        for i, ep in enumerate(edges):
            status = str(ep.get("status", ""))
            c_in_bytes = bytes.fromhex(str(ep["c_in_hex"]))
            c_in_pt = decode_point(c_in_bytes)
            dr_bytes = bytes.fromhex(str(ep["delta_r_point_hex"]))
            dr_pt = decode_point(dr_bytes)
            sig65 = bytes.fromhex(str(ep["conservation_sig_hex"]))

            if status == "surviving":
                surviving += 1
                c_out_hex = str(ep.get("c_out_hex") or "").lower()
                if not c_out_hex:
                    return {"valid": False, "reason": f"missing_c_out_edge_{i}"}
                c_out_bytes = bytes.fromhex(c_out_hex)
                c_out_pt = decode_point(c_out_bytes)

                res_rp = ep.get("residual_range_proof")
                if not isinstance(res_rp, dict):
                    return {"valid": False, "reason": f"missing_residual_range_proof_edge_{i}"}
                if str(res_rp.get("commitment_hex", "")).lower() != c_out_hex:
                    return {"valid": False, "reason": f"residual_range_commitment_mismatch_edge_{i}"}
                if int(res_rp.get("bit_length", 0)) != bit_length:
                    return {"valid": False, "reason": f"residual_range_bit_length_mismatch_edge_{i}"}
                if str(res_rp.get("nums_h_hex", "")).lower() != NUMS_H_HEX:
                    return {"valid": False, "reason": f"residual_range_nums_h_mismatch_edge_{i}"}
                if str(res_rp.get("context_tag_hex", "")).lower() != V18_RESIDUAL_RANGE_DOMAIN.hex():
                    return {"valid": False, "reason": f"residual_range_domain_mismatch_edge_{i}"}
                if not verify_pedersen_range64(res_rp):
                    return {"valid": False, "reason": f"invalid_residual_range64_proof_edge_{i}"}
                range_verified += 1

                # Verify exact Pedersen equation: C_in == C_delta + C_out + deltaR
                rhs = _from_jac(_j_add(_j_add(c_delta_j, _to_jac(c_out_pt)), _to_jac(dr_pt)))
                if rhs != c_in_pt:
                    return {"valid": False, "reason": f"edge_homomorphic_conservation_failed_edge_{i}"}

                msg = _edge_conservation_message(
                    cycle_id_bytes=cid_bytes,
                    edge_index=i,
                    bill_id32=bill_ids[i],
                    debtor_tag33=debtors[i],
                    creditor_tag33=creditors[i],
                    c_in33=c_in_bytes,
                    c_delta33=c_delta_bytes,
                    c_out33=c_out_bytes,
                    delta_r_pt33=dr_bytes,
                )
                if not schnorr_verify(sig65, msg, dr_bytes):
                    return {"valid": False, "reason": f"invalid_delta_r_schnorr_sig_edge_{i}"}

            elif status == "extinguished":
                extinguished += 1
                if ep.get("c_out_hex") is not None or ep.get("residual_range_proof") is not None:
                    return {"valid": False, "reason": f"extinguished_edge_has_residual_edge_{i}"}
                # Verify exact 100% wipeout Pedersen equation: C_in == C_delta + deltaR
                rhs = _from_jac(_j_add(c_delta_j, _to_jac(dr_pt)))
                if rhs != c_in_pt:
                    return {"valid": False, "reason": f"extinguished_homomorphic_conservation_failed_edge_{i}"}

                msg = _edge_conservation_message(
                    cycle_id_bytes=cid_bytes,
                    edge_index=i,
                    bill_id32=bill_ids[i],
                    debtor_tag33=debtors[i],
                    creditor_tag33=creditors[i],
                    c_in33=c_in_bytes,
                    c_delta33=c_delta_bytes,
                    c_out33=None,
                    delta_r_pt33=dr_bytes,
                )
                if not schnorr_verify(sig65, msg, dr_bytes):
                    return {"valid": False, "reason": f"invalid_extinguished_schnorr_sig_edge_{i}"}
            else:
                return {"valid": False, "reason": f"unknown_edge_status_{status}_edge_{i}"}

        if int(proof.get("surviving_count", -1)) != surviving:
            return {"valid": False, "reason": "surviving_count_mismatch"}
        if int(proof.get("extinguished_count", -1)) != extinguished:
            return {"valid": False, "reason": "extinguished_count_mismatch"}

        l1 = proof.get("l1_covenant_binding")
        if isinstance(l1, dict):
            if surviving > V18_MAX_RELAY_SURVIVORS and l1.get("ergo_l1_atomic_tx_count") is not None:
                return {"valid": False, "reason": "oversize_atomic_claim"}
            if "exceeds_relay_size_floor" in l1 and l1["exceeds_relay_size_floor"] is not (surviving > V18_MAX_RELAY_SURVIVORS):
                return {"valid": False, "reason": "relay_size_flag_mismatch"}
            if int(l1.get("auth_tokens_in", -1)) != k:
                return {"valid": False, "reason": "l1_auth_tokens_in_mismatch"}
            if int(l1.get("auth_tokens_out", -1)) != surviving:
                return {"valid": False, "reason": "l1_auth_tokens_out_mismatch"}
            if int(l1.get("auth_tokens_burned", -1)) != extinguished:
                return {"valid": False, "reason": "l1_auth_tokens_burned_mismatch"}

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "valid": True,
            "reason": "ok",
            "cycle_k": k,
            "surviving_edges": surviving,
            "extinguished_edges": extinguished,
            "range64_proofs_verified": range_verified,
            "bilateral_amounts_disclosed": 0,
            "base_money_moved": 0,
            "verify_ms": elapsed_ms,
        }
    except Exception as exc:
        return {"valid": False, "reason": f"exception:{type(exc).__name__}"}


def verify_v18_blind_cycle_netting(proof: dict[str, Any]) -> bool:
    """Statelessly verify a V18 Zero-Knowledge Multilateral Cycle Netting proof; returns strict bool."""
    return bool(verify_v18_blind_cycle_netting_detailed(proof).get("valid", False))


def build_v18_adversarial_transcripts(
    valid_proof: dict[str, Any],
    *,
    seed: bytes = b"valun-v18-adv",
) -> dict[str, Any]:
    """Construct real cryptographic tampered V18 proofs that `verify_v18_blind_cycle_netting` MUST reject."""
    bit_len = int(valid_proof["bit_length"])

    # 1. Delta == 0 no-op spam attack: commit to 0*H + r*G and attach a valid Range64(0)
    #    Fails because C_delta + (-H) = -H + r*G != 0*H + r*G!
    tampered_zero = copy.deepcopy(valid_proof)
    r_z = _deterministic_scalar(seed, "adv_delta_zero")
    c_zero, _ = fast_pedersen_commit(0, r_z)
    rp_zero = prove_pedersen_range64(value=0, blinding=r_z, bit_length=bit_len, context_tag=V18_DELTA_RANGE_DOMAIN)
    tampered_zero["c_delta_hex"] = c_zero.hex()
    tampered_zero["delta_minus_1_range_proof"] = rp_zero
    det_zero = verify_v18_blind_cycle_netting_detailed(tampered_zero)
    assert det_zero["valid"] is False

    # 2. Negative residual underflow attack: commit residual to (-10,000,000 mod N)*H + r*G
    #    (V094-01: supports 100%-wipeout cycles where surviving_count == 0 without StopIteration!)
    tampered_underflow = copy.deepcopy(valid_proof)
    surv_idx = next((i for i, ep in enumerate(tampered_underflow["edges"]) if ep["status"] == "surviving"), None)
    r_neg = _deterministic_scalar(seed, "adv_underflow")
    c_neg, _ = fast_pedersen_commit((N - 10_000_000) % N, r_neg)
    if surv_idx is not None:
        tampered_underflow["edges"][surv_idx]["c_out_hex"] = c_neg.hex()
    else:
        surv_idx = 0
        tampered_underflow["edges"][0]["status"] = "surviving"
        tampered_underflow["edges"][0]["c_out_hex"] = c_neg.hex()
        tampered_underflow["edges"][0]["residual_range_proof"] = prove_pedersen_range64(
            value=10_000_000, blinding=r_neg, bit_length=bit_len, context_tag=V18_RESIDUAL_RANGE_DOMAIN
        )
    det_underflow = verify_v18_blind_cycle_netting_detailed(tampered_underflow)
    assert det_underflow["valid"] is False

    # 3. Mismatched Delta inflation attack: replace edge 1's residual with a valid Range64 for a different amount
    tampered_mismatch = copy.deepcopy(valid_proof)
    mm_idx = next(
        (i for i, ep in enumerate(tampered_mismatch["edges"]) if i != 0 and ep["status"] == "surviving"),
        1 if len(tampered_mismatch["edges"]) > 1 and tampered_mismatch["edges"][surv_idx]["status"] != "surviving" else surv_idx,
    )
    r_mm = _deterministic_scalar(seed, "adv_mismatch")
    rp_mm = prove_pedersen_range64(value=999_999, blinding=r_mm, bit_length=bit_len, context_tag=V18_RESIDUAL_RANGE_DOMAIN)
    tampered_mismatch["edges"][mm_idx]["status"] = "surviving"
    tampered_mismatch["edges"][mm_idx]["c_out_hex"] = rp_mm["commitment_hex"]
    tampered_mismatch["edges"][mm_idx]["residual_range_proof"] = rp_mm
    det_mismatch = verify_v18_blind_cycle_netting_detailed(tampered_mismatch)
    assert det_mismatch["valid"] is False

    # 4. Broken cycle closure attack: mutate last edge's creditor tag so cycle fails to close
    tampered_broken = copy.deepcopy(valid_proof)
    rogue_pk = KeyPair.from_seed(seed + b":rogue-creditor").pubkey
    tampered_broken["edges"][-1]["creditor_tag_hex"] = rogue_pk.hex()
    det_broken = verify_v18_blind_cycle_netting_detailed(tampered_broken)
    assert det_broken["valid"] is False

    # 5. Forged Range64 bit commitment attack: add +H to bit 0 (turning {0,1}*H into {1,2}*H!)
    tampered_bit = copy.deepcopy(valid_proof)
    b0_hex = tampered_bit["delta_minus_1_range_proof"]["bit_commitments_hex"][0]
    b0_forged = _point_add(decode_point(bytes.fromhex(b0_hex)), H_POINT)
    assert b0_forged is not None
    tampered_bit["delta_minus_1_range_proof"]["bit_commitments_hex"][0] = encode_point(b0_forged).hex()
    det_bit = verify_v18_blind_cycle_netting_detailed(tampered_bit)
    assert det_bit["valid"] is False

    return {
        "adversarial_delta_zero_transcript": {
            "attack": "delta_zero_noop_spam",
            "description": "Attacker submits C_delta = 0*H + r*G with valid Range64(0) to pass no-op cycle; rejected by C_delta + (-H) Range64 check.",
            "verified": det_zero["valid"],
            "rejection_reason": det_zero["reason"],
            "tampered_proof": tampered_zero,
        },
        "adversarial_underflow_transcript": {
            "attack": "negative_residual_modular_underflow",
            "description": "Attacker sets surviving residual C_out to (-10,000,000 mod N)*H + r*G (Delta > v_i underflow); rejected by Range64 binding.",
            "verified": det_underflow["valid"],
            "rejection_reason": det_underflow["reason"],
            "tampered_proof": tampered_underflow,
        },
        "adversarial_mismatched_delta_transcript": {
            "attack": "mismatched_delta_inflation",
            "description": "Attacker supplies a different reduction Delta2 != Delta on edge 1 with a valid Range64 residual; rejected by single-C_delta homomorphic conservation.",
            "verified": det_mismatch["valid"],
            "rejection_reason": det_mismatch["reason"],
            "tampered_proof": tampered_mismatch,
        },
        "adversarial_broken_cycle_transcript": {
            "attack": "broken_cycle_closure",
            "description": "Attacker replaces last edge creditor tag so cycle fails to close back to party 0; rejected by topology verifier.",
            "verified": det_broken["valid"],
            "rejection_reason": det_broken["reason"],
            "tampered_proof": tampered_broken,
        },
        "adversarial_forged_range_bit_transcript": {
            "attack": "forged_range64_bit_commitment_2h",
            "description": "Attacker mutates bit 0 commitment by +H ({1,2}*H instead of {0,1}*H); rejected by Range64 Horner & CDS Sigma OR-ring verification.",
            "verified": det_bit["valid"],
            "rejection_reason": det_bit["reason"],
            "tampered_proof": tampered_bit,
        },
    }


def run_v18_cycle_net_demo(
    *,
    include_adversarial: bool = True,
    seed: bytes | None = b"valun-v18-10m-cls-demo",
) -> dict[str, Any]:
    """Run the flagship 4-party $10,000,000 ($10M) V18 Zero-Knowledge Multilateral Cycle Netting benchmark.

    Circular gross debt book (USD cents, 100 cents = $1.00):
      - Desk-Alpha -> Desk-Beta : $2,550,000.00 (255,000,000 cents)
      - Desk-Beta  -> Desk-Gamma: $2,500,000.00 (250,000,000 cents)
      - Desk-Gamma -> Desk-Delta: $2,450,000.00 (245,000,000 cents)
      - Desk-Delta -> Desk-Alpha: $2,500,000.00 (250,000,000 cents)
      -------------------------------------------------------------
      Total Gross Obligations   : $10,000,000.00
      Uniform Clearing Delta    : $2,450,000.00
      Total Cancelled (4x Delta): $9,800,000.00  (98.00% gross compression!)
      Net Residual Remaining    : $200,000.00    (3 surviving + 1 fully extinguished!)
      Base Money Moved          : $0.00
      Ergo L1 Atomic TXs        : 1
    """
    demo_edges = [
        {
            "debtor": "Desk-Alpha",
            "creditor": "Desk-Beta",
            "amount": 255_000_000,
            "work_spec": "cls-fx-leg-alpha-beta-q4",
        },
        {
            "debtor": "Desk-Beta",
            "creditor": "Desk-Gamma",
            "amount": 250_000_000,
            "work_spec": "cls-fx-leg-beta-gamma-q4",
        },
        {
            "debtor": "Desk-Gamma",
            "creditor": "Desk-Delta",
            "amount": 245_000_000,
            "work_spec": "cls-fx-leg-gamma-delta-q4",
        },
        {
            "debtor": "Desk-Delta",
            "creditor": "Desk-Alpha",
            "amount": 250_000_000,
            "work_spec": "cls-fx-leg-delta-alpha-q4",
        },
    ]

    gross_cents = sum(e["amount"] for e in demo_edges)
    delta_cents = min(e["amount"] for e in demo_edges)
    cancelled_cents = delta_cents * len(demo_edges)
    residual_cents = gross_cents - cancelled_cents
    compression_bps = (cancelled_cents * 10_000) // gross_cents
    compression_pct = round((cancelled_cents * 100.0) / gross_cents, 2)

    proof = prove_v18_blind_cycle_netting(
        demo_edges,
        delta=delta_cents,
        unit_scale=1,
        bit_length=V18_RANGE_BITS,
        cycle_id="v18-cls-10m-4party-demo",
        seed=seed,
    )
    verification = verify_v18_blind_cycle_netting_detailed(proof)
    if not verification["valid"]:
        raise RuntimeError(f"V18 demo proof failed self-verification: {verification}")

    result: dict[str, Any] = {
        "ok": True,
        "schema": "valun-v18-cycle-net-demo/1",
        "headline": "4-party $10,000,000 confidential debt cycle compressed 98.0% ($9,800,000 cancelled, $200,000 residual) in 1 atomic Ergo L1 TX with $0 base money moved",
        "metrics": {
            "parties_count": len(demo_edges),
            "gross_obligations_usd_cents": gross_cents,
            "gross_obligations_usd": round(gross_cents / 100.0, 2),
            "uniform_delta_usd_cents": delta_cents,
            "uniform_delta_usd": round(delta_cents / 100.0, 2),
            "cancelled_obligations_usd_cents": cancelled_cents,
            "cancelled_obligations_usd": round(cancelled_cents / 100.0, 2),
            "net_residual_usd_cents": residual_cents,
            "net_residual_usd": round(residual_cents / 100.0, 2),
            "compression_pct": compression_pct,
            "compression_bps": compression_bps,
            "base_money_moved_usd": 0.0,
            "ergo_l1_atomic_tx_count": 1,
            "surviving_edges": proof["surviving_count"],
            "extinguished_edges": proof["extinguished_count"],
            "auth_tokens_burned": proof["l1_covenant_binding"]["auth_tokens_burned"],
            "bilateral_amounts_disclosed_in_proof": 0,
            "counterparty_addresses_disclosed_in_proof": 0,
            "range_bit_width": V18_RANGE_BITS,
            "prove_ms": proof["prove_ms"],
            "verify_ms": verification["verify_ms"],
        },
        "verification": verification,
        "l1_attestation": load_v18_covenant_metadata(),
        "proof": proof,
    }

    if include_adversarial:
        adv = build_v18_adversarial_transcripts(proof, seed=seed or b"valun-v18-adv")
        result.update(adv)
        result["adversarial_summary"] = {
            "total": len(adv),
            "rejected": sum(1 for item in adv.values() if item["verified"] is False),
            "all_rejected": all(item["verified"] is False for item in adv.values()),
        }

    return result


__all__ = [
    "NEG_H_BYTES",
    "NEG_H_HEX",
    "NEG_H_POINT",
    "NUMS_H_HEX",
    "V18_COVENANT_FILENAME",
    "V18_CYCLE_NETTING_SCHEMA",
    "V18_DEFAULT_AUTH_TOKEN_ID_HEX",
    "V18_DELTA_RANGE_DOMAIN",
    "V18_EDGE_CONSERVATION_DOMAIN",
    "V18_MAX_CYCLE_K",
    "V18_MAX_RELAY_SURVIVORS",
    "V18_MIN_CYCLE_K",
    "V18_RANGE_BITS",
    "V18_RESIDUAL_RANGE_DOMAIN",
    "V18_VM_PROOFS_FILENAME",
    "build_v18_adversarial_transcripts",
    "load_v18_covenant_metadata",
    "prove_v18_blind_cycle_netting",
    "run_v18_cycle_net_demo",
    "verify_v18_blind_cycle_netting",
    "verify_v18_blind_cycle_netting_detailed",
]
