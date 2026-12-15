"""Formal & Adversarial Ergo 6.0.8 Sigma VM Verification for V18 Zero-Knowledge Multilateral Cycle Netting.

Boots real unmodified `C:\\Users\\fitzd\\ergo-mainnet\\ergo-6.0.8.jar` offline (127.0.0.1, zero peers)
and executes 31 real Sigma VM scenarios (12 strictly balanced positive Leader/Follower/Action-1 paths
+ 19 adversarial exploit rejections) directly inside `/script/executeWithContext` (treeVersion=1):

  - True 64-bit native Ergo L1 `Range64` proofs (`unit = 1`, 64x `COR(ProveDlog(C_b), ProveDlog(C_b * -H))`):
      * Leader (`INPUTS(0)`) proves `C_delta * (-H)` in `[0, 2^64 - 1]` (`Delta >= 1`) + surviving
        `OUTPUTS(0).R5` in `[0, 2^64 - 1]` (128 CORs + K DLogs!)
      * Every surviving Follower (`INPUTS(i)`) proves `OUTPUTS(i).R5` in `[0, 2^64 - 1]` (64 CORs!)
  - Positive proofs cover:
      * 3-node partial residual compression (Leader + Follower 1 + Follower 2)
      * 3-node 100% full cycle wipeout & atomic `authTokenId` burn (Leader + Follower)
      * 4-party `$10,000,000` (`$10M`) mixed cycle (`$2.60M -> $2.50M -> $2.45M -> $2.45M`, `Delta = $2.45M`,
        `98.0%` compression leaving `$0.15M, $0.05M, $0, $0` in 1 atomic L1 TX - Leader + surviving + extinguished Followers!)
      * Action 1 bilateral cooperative extinguish + maturity collateral release
  - Hostile exploit rejections cover all 17 Operation Ironclad attack classes (Delta=0 no-op, negative
    residual underflow, mismatched Delta inflation, broken/K=2 cycle, duplicate node/billId replay,
    unauthenticated fake bill, blinding cheat, ERG collateral & miner-fee siphon, fake extinguish
    redirect & auth-token escape, forged 2*H bit commitment, spoofed non-V18 leader, self-loop, and
    cross-action leader hijack).

Writes `contracts/V18_CYCLE_NETTING_VM_PROOFS.json` and syncs ONLY `v18_zk_cycle_netting.es`,
`V18_CYCLE_NETTING_VM_PROOFS.json`, and `COMPILED_MANIFEST.json` into `valun_core/package_data/`.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from contracts._vm_proof_helpers import (
    assert_fixture_balanced,
    assert_sigma_prop_exact,
    build_l1_range24_bit_commitments,
    count_cor_nodes,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
)
from valun_core.schnorr import KeyPair, N, _point_add, _point_mul, decode_point, encode_point
from valun_core.zk_privacy import H_POINT, NUMS_H_HEX, pedersen_commit, verify_nums_h
from valun_core.zk_range_and_clearing import fast_pedersen_commit

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PROOFS_OUT = CONTRACTS_DIR / "V18_CYCLE_NETTING_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = 19078
P2P_PORT = 19055
API_KEY = "valun-v18-cycle-netting-vm"
V18_RANGE_BITS = 64
V18_UNIT_SCALE = 1


def http_json(method: str, path: str, payload: dict | None = None, timeout: float = 30.0) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"api_key": API_KEY, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw
    except (urllib.error.URLError, OSError) as exc:
        return 0, str(exc)


def sigma_kind(val: dict) -> str:
    if "condition" in val:
        return f"TrivialProp({val['condition']})"
    cors = count_cor_nodes(val)
    if "op" in val:
        op_map = {152: "CAND", -106: "CAND", 151: "COR", -105: "COR", -51: "ProveDlog", 205: "ProveDlog"}
        name = op_map.get(val["op"], str(val["op"]))
        if name == "ProveDlog" and "h" in val:
            return f"ProveDlog({val['h'][:12]}...)"
        return f"{name}(args={len(val.get('args', []))}, cors={cors})"
    if "h" in val:
        return f"ProveDlog({val['h'][:12]}...)"
    return str(val)[:60]


def build_range64_bits(value: int, blinding_r: int) -> list[bytes]:
    return build_l1_range24_bit_commitments(
        value,
        blinding_r,
        unit=V18_UNIT_SCALE,
        bit_length=V18_RANGE_BITS,
    )


def main() -> int:
    assert verify_nums_h(), "NUMS generator H self-check failed"
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    v18_meta = manifest["contracts"]["v18_zk_cycle_netting.es"]
    v18_tree = v18_meta["ergo_tree_hex"]
    v18_src = (CONTRACTS_DIR / "v18_zk_cycle_netting.es").read_text(encoding="utf-8")

    h_cur = 1_940_000
    maturity_h = h_cur + 2_000
    min_box_val = 1_500_000

    auth_token_id = blake2b256(b"valun-v18-syndicate-auth-token-id").hex()
    fake_auth_token_id = blake2b256(b"valun-v18-fake-auth-token-id").hex()

    # Deterministic stealth counterparty tags (33B compressed secp256k1 pubkeys)
    party_a = KeyPair.from_seed(b"v18-party-alpha-stealth")
    party_b = KeyPair.from_seed(b"v18-party-beta-stealth")
    party_c = KeyPair.from_seed(b"v18-party-gamma-stealth")
    party_d = KeyPair.from_seed(b"v18-party-delta-stealth")
    parties_8 = [KeyPair.from_seed(f"v18-max8-party-{i}".encode()) for i in range(8)]
    parties_9 = [KeyPair.from_seed(f"v18-over9-party-{i}".encode()) for i in range(9)]
    sponsor_kp = KeyPair.from_seed(b"v18-fee-sponsor")
    attacker_kp = KeyPair.from_seed(b"v18-attacker")

    ret_trees = [
        p2pk_ergo_tree_hex(KeyPair.from_seed(f"v18-collateral-return-{i}".encode()).pubkey)
        for i in range(4)
    ]
    ret_hashes = [blake2b256(bytes.fromhex(t)) for t in ret_trees]
    attacker_tree = p2pk_ergo_tree_hex(attacker_kp.pubkey)

    def mk_obligation_box(
        *,
        debtor_pk: bytes,
        creditor_pk: bytes,
        commit_c: bytes,
        bill_id32: bytes,
        spec_hash32: bytes,
        ret_hash32: bytes,
        value: int = min_box_val,
        maturity: int = maturity_h,
        min_val: int = min_box_val,
        cycle_count: int = 0,
        flags: int = 0,
        token_id: str | None = auth_token_id,
        tx_hex: str = "11" * 32,
        index: int = 0,
    ) -> dict:
        assets = [{"tokenId": token_id, "amount": 1}] if token_id else []
        return make_ergo_box(
            value=value,
            ergo_tree_hex=v18_tree,
            creation_height=h_cur - 10,
            assets=assets,
            registers={
                "R4": sigma_coll_byte(debtor_pk + creditor_pk),
                "R5": sigma_group_element(commit_c),
                "R6": sigma_coll_byte(bill_id32 + spec_hash32),
                "R7": sigma_coll_long([maturity, min_val, cycle_count, flags]),
                "R8": sigma_coll_byte(ret_hash32),
            },
            tx_id_hex=tx_hex,
            index=index,
        )

    def _ctx(
        *,
        self_box: dict,
        inputs: list[dict],
        outputs: list[dict],
        extension: dict,
        height: int = h_cur,
    ) -> dict:
        idx = next(i for i, b in enumerate(inputs) if b["boxId"] == self_box["boxId"])
        return make_ergo_like_context(
            height=height,
            boxes_to_spend=inputs,
            outputs=outputs,
            self_index=idx,
            extension=extension,
        )

    def build_cycle_fixture(
        *,
        tag: str,
        parties: list[KeyPair],
        amounts: list[int],
        delta: int,
        fee_value: int = 1_000_000,
    ) -> dict:
        k = len(parties)
        assert len(amounts) == k and delta >= 1
        c_delta, r_delta = pedersen_commit(delta, int.from_bytes(blake2b256(f"{tag}:r_delta".encode()), "big") % (N - 1) + 1)
        delta_bits = build_range64_bits(delta - 1, r_delta)

        in_boxes: list[dict] = []
        out_boxes: list[dict] = []
        delta_r_pts: list[bytes] = []
        out_bits: list[list[bytes] | None] = []
        r_ins: list[int] = []
        r_outs: list[int | None] = []
        bill_ids: list[bytes] = []
        spec_hashes: list[bytes] = []

        for i in range(k):
            deb = parties[i].pubkey
            cred = parties[(i + 1) % k].pubkey
            r_in = int.from_bytes(blake2b256(f"{tag}:r_in:{i}".encode()), "big") % (N - 1) + 1
            c_in, _ = pedersen_commit(amounts[i], r_in)
            bid = blake2b256(f"{tag}:bill:{i}".encode())
            sh = blake2b256(f"{tag}:spec:{i}".encode())
            r_ins.append(r_in)
            bill_ids.append(bid)
            spec_hashes.append(sh)

            in_b = mk_obligation_box(
                debtor_pk=deb,
                creditor_pk=cred,
                commit_c=c_in,
                bill_id32=bid,
                spec_hash32=sh,
                ret_hash32=ret_hashes[i % len(ret_hashes)],
                value=min_box_val,
                cycle_count=0,
                tx_hex=blake2b256(f"{tag}:in_tx:{i}".encode()).hex(),
                index=i,
            )
            in_boxes.append(in_b)

            residual = amounts[i] - delta
            assert residual >= 0
            if residual > 0:
                r_out = int.from_bytes(blake2b256(f"{tag}:r_out:{i}".encode()), "big") % (N - 1) + 1
                dr = (r_in - r_delta - r_out) % N
                if dr == 0:
                    r_out = (r_out + 1) % N or 1
                    dr = (r_in - r_delta - r_out) % N
                c_out, _ = pedersen_commit(residual, r_out)
                dr_pt = KeyPair.from_secret(dr.to_bytes(32, "big")).pubkey
                out_b = mk_obligation_box(
                    debtor_pk=deb,
                    creditor_pk=cred,
                    commit_c=c_out,
                    bill_id32=bid,
                    spec_hash32=sh,
                    ret_hash32=ret_hashes[i % len(ret_hashes)],
                    value=min_box_val,
                    cycle_count=1,
                    tx_hex=blake2b256(f"{tag}:out_tx".encode()).hex(),
                    index=i,
                )
                out_boxes.append(out_b)
                delta_r_pts.append(dr_pt)
                out_bits.append(build_range64_bits(residual, r_out))
                r_outs.append(r_out)
            else:
                dr = (r_in - r_delta) % N
                assert dr != 0
                dr_pt = KeyPair.from_secret(dr.to_bytes(32, "big")).pubkey
                out_b = make_ergo_box(
                    value=min_box_val,
                    ergo_tree_hex=ret_trees[i % len(ret_trees)],
                    creation_height=h_cur,
                    assets=[],
                    tx_id_hex=blake2b256(f"{tag}:out_tx".encode()).hex(),
                    index=i,
                )
                out_boxes.append(out_b)
                delta_r_pts.append(dr_pt)
                out_bits.append(None)
                r_outs.append(None)

        sponsor = make_ergo_box(
            value=fee_value,
            ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
            creation_height=h_cur - 5,
            tx_id_hex=blake2b256(f"{tag}:sponsor".encode()).hex(),
            index=k,
        )
        fee_box = make_ergo_box(
            value=fee_value,
            ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
            creation_height=h_cur,
            tx_id_hex=blake2b256(f"{tag}:out_tx".encode()).hex(),
            index=k,
        )
        inputs = in_boxes + [sponsor]
        outputs = out_boxes + [fee_box]

        leader_ext = {
            "0": sigma_byte(0),
            "1": sigma_int(k),
            "2": sigma_group_element(c_delta),
            "3": sigma_coll_group_element(delta_r_pts),
            "4": sigma_coll_group_element(delta_bits),
        }
        if out_bits[0] is not None:
            leader_ext["5"] = sigma_coll_group_element(out_bits[0])

        follower_exts: list[dict] = []
        for i in range(1, k):
            fext = {"0": sigma_byte(0), "1": sigma_int(i)}
            if out_bits[i] is not None:
                fext["4"] = sigma_coll_group_element(out_bits[i])  # type: ignore[arg-type]
            follower_exts.append(fext)

        return {
            "k": k,
            "c_delta": c_delta,
            "r_delta": r_delta,
            "delta_bits": delta_bits,
            "delta_r_pts": delta_r_pts,
            "out_bits": out_bits,
            "r_ins": r_ins,
            "r_outs": r_outs,
            "bill_ids": bill_ids,
            "spec_hashes": spec_hashes,
            "in_boxes": in_boxes,
            "out_boxes": out_boxes,
            "sponsor": sponsor,
            "fee_box": fee_box,
            "inputs": inputs,
            "outputs": outputs,
            "leader_ext": leader_ext,
            "follower_exts": follower_exts,
        }

    # ------------------------------------------------------------------
    # Build 3 canonical positive cycle fixtures
    # ------------------------------------------------------------------
    # 1) 3-node partial compression (all 3 survive)
    fx3_partial = build_cycle_fixture(
        tag="fx3-partial",
        parties=[party_a, party_b, party_c],
        amounts=[500_000, 400_000, 350_000],
        delta=300_000,
    )
    # 2) 3-node 100% full wipeout (all 3 extinguish, 3 auth tokens burned -> 0!)
    fx3_wipeout = build_cycle_fixture(
        tag="fx3-wipeout",
        parties=[party_a, party_b, party_c],
        amounts=[1_000_000, 1_000_000, 1_000_000],
        delta=1_000_000,
    )
    # 3) 4-party $10,000,000 ($10M) mixed cycle (98.0% compression: 2 survive + 2 extinguish!)
    #    Amounts in USD cents: $2.60M, $2.50M, $2.45M, $2.45M -> gross $10.00M, Delta = $2.45M
    #    Total cancelled = 4 * $2.45M = $9.80M (98.0%), residuals = $0.15M, $0.05M, $0, $0
    fx4_10m = build_cycle_fixture(
        tag="fx4-10m-mixed",
        parties=[party_a, party_b, party_c, party_d],
        amounts=[260_000_000, 250_000_000, 245_000_000, 245_000_000],
        delta=245_000_000,
    )
    # 4) 8-party max-K blind cycle (proves upper bound K=8 executes under budget!)
    fx8_max = build_cycle_fixture(
        tag="fx8-max-k",
        parties=parties_8,
        amounts=[1_050_000, 1_040_000, 1_030_000, 1_020_000, 1_010_000, 1_000_000, 1_000_000, 1_080_000],
        delta=1_000_000,
    )
    # 9-party over-max-K fixture (for adv14 rejection)
    fx9_over = build_cycle_fixture(
        tag="fx9-over-max",
        parties=parties_9,
        amounts=[500_000] * 9,
        delta=500_000,
    )

    # Action 1 fixtures (single V18 box)
    single_box = fx3_partial["in_boxes"][0]
    single_sponsor = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
        creation_height=h_cur - 5,
        tx_id_hex="a1" * 32,
        index=1,
    )
    single_ret_out = make_ergo_box(
        value=min_box_val,
        ergo_tree_hex=ret_trees[0],
        creation_height=h_cur,
        assets=[],
        tx_id_hex="a2" * 32,
        index=0,
    )
    single_fee_out = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=h_cur,
        tx_id_hex="a2" * 32,
        index=1,
    )

    # ------------------------------------------------------------------
    # Build 17 Adversarial Exploit Fixtures
    # ------------------------------------------------------------------
    # Adv 1: Delta == 0 no-op spam (C_delta = 0*H + r*G -> C_delta * (-H) = -H + r*G; cannot reconstruct 0-bit range!)
    c_zero, r_zero = pedersen_commit(0, 1234567)
    bits_zero = build_range64_bits(0, r_zero)
    adv1_outs = []
    adv1_drs = []
    for i in range(3):
        r_out = fx3_partial["r_outs"][i]
        assert r_out is not None
        dr = (fx3_partial["r_ins"][i] - r_zero - r_out) % N
        c_same, _ = pedersen_commit([500_000, 400_000, 350_000][i], r_out)
        adv1_drs.append(KeyPair.from_secret(dr.to_bytes(32, "big")).pubkey)
        b_copy = dict(fx3_partial["out_boxes"][i], additionalRegisters=dict(fx3_partial["out_boxes"][i]["additionalRegisters"], R5=sigma_group_element(c_same)))
        adv1_outs.append(b_copy)
    adv1_out0_bits = build_range64_bits(500_000, fx3_partial["r_outs"][0])  # type: ignore[arg-type]

    # Adv 2: Negative residual underflow (Delta = 400k > edge 2's 350k -> v_2' = -50k mod N!)
    c_delta_400k, r_d400 = pedersen_commit(400_000, 999888777)
    c_neg_res, r_neg_res = fast_pedersen_commit((N - 50_000) % N, 555444333)
    fake_pos_bits_neg = build_range64_bits(50_000, r_neg_res)
    adv2_out2 = dict(
        fx3_partial["out_boxes"][2],
        additionalRegisters=dict(fx3_partial["out_boxes"][2]["additionalRegisters"], R5=sigma_group_element(c_neg_res)),
    )
    adv2_outputs = [fx3_partial["out_boxes"][0], fx3_partial["out_boxes"][1], adv2_out2, fx3_partial["fee_box"]]

    # Adv 3: Mismatched Delta inflation (Edge 1 tries to subtract 200k instead of shared Delta=300k!)
    c_inflated_out1, r_inf1 = pedersen_commit(200_000, fx3_partial["r_outs"][1])  # 400k - 200k instead of 400k - 300k!
    adv3_out1 = dict(
        fx3_partial["out_boxes"][1],
        additionalRegisters=dict(fx3_partial["out_boxes"][1]["additionalRegisters"], R5=sigma_group_element(c_inflated_out1)),
    )
    adv3_outputs = [fx3_partial["out_boxes"][0], adv3_out1, fx3_partial["out_boxes"][2], fx3_partial["fee_box"]]

    # Adv 4a: Dropped edge / broken open cycle (A -> B -> C -> D where cred_2 = D != deb_0 = A)
    broken_in2 = mk_obligation_box(
        debtor_pk=party_c.pubkey,
        creditor_pk=party_d.pubkey,  # broken closure: D != A!
        commit_c=pedersen_commit(350_000, fx3_partial["r_ins"][2])[0],
        bill_id32=fx3_partial["bill_ids"][2],
        spec_hash32=fx3_partial["spec_hashes"][2],
        ret_hash32=ret_hashes[2],
        tx_hex="4a" * 32,
        index=2,
    )
    broken_out2 = mk_obligation_box(
        debtor_pk=party_c.pubkey,
        creditor_pk=party_d.pubkey,
        commit_c=pedersen_commit(50_000, fx3_partial["r_outs"][2])[0],  # type: ignore[arg-type]
        bill_id32=fx3_partial["bill_ids"][2],
        spec_hash32=fx3_partial["spec_hashes"][2],
        ret_hash32=ret_hashes[2],
        cycle_count=1,
        tx_hex="4b" * 32,
        index=2,
    )

    # Adv 4b: Bilateral K=2 cycle rejected (below K >= 3 multilateral threshold)
    k2_in0 = mk_obligation_box(
        debtor_pk=party_a.pubkey,
        creditor_pk=party_b.pubkey,
        commit_c=pedersen_commit(500_000, 101)[0],
        bill_id32=blake2b256(b"k2-0"),
        spec_hash32=blake2b256(b"k2-s0"),
        ret_hash32=ret_hashes[0],
        tx_hex="4c" * 32,
        index=0,
    )
    k2_in1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_a.pubkey,
        commit_c=pedersen_commit(500_000, 102)[0],
        bill_id32=blake2b256(b"k2-1"),
        spec_hash32=blake2b256(b"k2-s1"),
        ret_hash32=ret_hashes[1],
        tx_hex="4d" * 32,
        index=1,
    )

    # Adv 5a: Duplicate node (figure-8: A -> B -> A -> B -> A on 4 edges -> deb_0 == deb_2!)
    fig8_in2 = mk_obligation_box(
        debtor_pk=party_a.pubkey,
        creditor_pk=party_d.pubkey,
        commit_c=pedersen_commit(245_000_000, fx4_10m["r_ins"][2])[0],
        bill_id32=fx4_10m["bill_ids"][2],
        spec_hash32=fx4_10m["spec_hashes"][2],
        ret_hash32=ret_hashes[2],
        tx_hex="5a" * 32,
        index=2,
    )
    fig8_in1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_a.pubkey,  # closes back to A early -> A appears twice!
        commit_c=pedersen_commit(250_000_000, fx4_10m["r_ins"][1])[0],
        bill_id32=fx4_10m["bill_ids"][1],
        spec_hash32=fx4_10m["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        tx_hex="5b" * 32,
        index=1,
    )

    # Adv 5b: Duplicate billId32 replay (edge 1 reuses edge 0's billId32)
    dup_bid_in1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_c.pubkey,
        commit_c=pedersen_commit(400_000, fx3_partial["r_ins"][1])[0],
        bill_id32=fx3_partial["bill_ids"][0],  # duplicate billId32!
        spec_hash32=fx3_partial["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        tx_hex="5c" * 32,
        index=1,
    )
    dup_bid_out1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_c.pubkey,
        commit_c=pedersen_commit(100_000, fx3_partial["r_outs"][1])[0],  # type: ignore[arg-type]
        bill_id32=fx3_partial["bill_ids"][0],
        spec_hash32=fx3_partial["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        cycle_count=1,
        tx_hex="5d" * 32,
        index=1,
    )

    # Adv 6: Unauthenticated fake bill injection (wrong authTokenId on edge 1)
    unauth_in1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_c.pubkey,
        commit_c=pedersen_commit(400_000, fx3_partial["r_ins"][1])[0],
        bill_id32=fx3_partial["bill_ids"][1],
        spec_hash32=fx3_partial["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        token_id=fake_auth_token_id,
        tx_hex="6a" * 32,
        index=1,
    )
    unauth_out1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_c.pubkey,
        commit_c=pedersen_commit(100_000, fx3_partial["r_outs"][1])[0],  # type: ignore[arg-type]
        bill_id32=fx3_partial["bill_ids"][1],
        spec_hash32=fx3_partial["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        cycle_count=1,
        token_id=fake_auth_token_id,
        tx_hex="6b" * 32,
        index=1,
    )

    # Adv 7: Blinding factor cheat (tampered deltaR_1 point breaks C_1 == C_delta * C_1' * deltaR_1)
    bad_drs = list(fx3_partial["delta_r_pts"])
    bad_drs[1] = attacker_kp.pubkey
    adv7_ext = dict(fx3_partial["leader_ext"], **{"3": sigma_coll_group_element(bad_drs)})

    # Adv 8a: ERG collateral siphon from obligation OUTPUTS(0) (drains 100k nanoERG)
    siphon_out0 = dict(fx3_partial["out_boxes"][0], value=min_box_val - 100_000)
    siphon_fee = dict(fx3_partial["fee_box"], value=1_100_000)
    adv8a_outputs = [siphon_out0, fx3_partial["out_boxes"][1], fx3_partial["out_boxes"][2], siphon_fee]

    # Adv 8b: Excessive miner fee (> 2,000,000 nanoERG cap)
    big_sponsor = make_ergo_box(
        value=2_500_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
        creation_height=h_cur - 5,
        tx_id_hex="8b" * 32,
        index=3,
    )
    big_fee = make_ergo_box(
        value=2_500_000,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=h_cur,
        tx_id_hex="8c" * 32,
        index=3,
    )
    adv8b_inputs = fx3_partial["in_boxes"] + [big_sponsor]
    adv8b_outputs = fx3_partial["out_boxes"] + [big_fee]

    # Adv 9a: Fake extinguish redirecting collateral to attacker script instead of R8
    stolen_ret_out2 = make_ergo_box(
        value=min_box_val,
        ergo_tree_hex=attacker_tree,
        creation_height=h_cur,
        assets=[],
        tx_id_hex="9a" * 32,
        index=2,
    )
    adv9a_outputs = [fx3_wipeout["out_boxes"][0], fx3_wipeout["out_boxes"][1], stolen_ret_out2, fx3_wipeout["fee_box"]]

    # Adv 9b: Extinguish auth-token escape (sneaking burned authTokenId into a rogue output!)
    rogue_tok_out = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=attacker_tree,
        creation_height=h_cur,
        assets=[{"tokenId": auth_token_id, "amount": 1}],
        tx_id_hex="9b" * 32,
        index=4,
    )
    adv9b_sponsor = make_ergo_box(
        value=2_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
        creation_height=h_cur - 5,
        tx_id_hex="9c" * 32,
        index=3,
    )
    adv9b_inputs = fx3_wipeout["in_boxes"] + [adv9b_sponsor]
    adv9b_outputs = fx3_wipeout["out_boxes"] + [fx3_wipeout["fee_box"], rogue_tok_out]

    # Adv 10: Forged Range64 bit commitment (replace bit 0 with 2*H + r*G instead of {0,1}*H + r*G!)
    forged_bits = list(fx3_partial["out_bits"][1])  # type: ignore[arg-type]
    # Add +H to LSB (which is index 63 in MSB-first list) -> shifts 1*H to 2*H, breaking Horner reconstruction!
    forged_lsb_pt = _point_add(decode_point(forged_bits[-1]), H_POINT)
    assert forged_lsb_pt is not None
    forged_bits[-1] = encode_point(forged_lsb_pt)
    adv10_fext = {"0": sigma_byte(0), "1": sigma_int(1), "4": sigma_coll_group_element(forged_bits)}

    # Adv 11: Spoofed follower spent alongside non-V18 INPUTS(0)
    non_v18_in0 = make_ergo_box(
        value=min_box_val,
        ergo_tree_hex=attacker_tree,
        creation_height=h_cur - 5,
        assets=[{"tokenId": auth_token_id, "amount": 1}],
        tx_id_hex="1a" * 32,
        index=0,
    )
    adv11_inputs = [non_v18_in0] + fx3_partial["in_boxes"]
    adv11_outputs = [non_v18_in0] + fx3_partial["out_boxes"]

    # Adv 12: Self-loop obligation (debtorTag == creditorTag)
    self_loop_in0 = mk_obligation_box(
        debtor_pk=party_a.pubkey,
        creditor_pk=party_a.pubkey,
        commit_c=pedersen_commit(500_000, fx3_partial["r_ins"][0])[0],
        bill_id32=fx3_partial["bill_ids"][0],
        spec_hash32=fx3_partial["spec_hashes"][0],
        ret_hash32=ret_hashes[0],
        tx_hex="1c" * 32,
        index=0,
    )
    adv12_inputs = [self_loop_in0, fx3_partial["in_boxes"][1], fx3_partial["in_boxes"][2], fx3_partial["sponsor"]]

    # Adv 13: Cross-action leader hijack (INPUTS(0) tries Action 1 while Followers are in INPUTS!)
    adv13_ext = {"0": sigma_byte(1)}

    # Adv 15 (v0.9.4 proactive V18 audit): Malformed R4 with 0x00*33 identity point trying Action 1 zero-sig bypass!
    identity_r4_box = mk_obligation_box(
        debtor_pk=b"\x00" * 33,
        creditor_pk=party_b.pubkey,
        commit_c=pedersen_commit(500_000, fx3_partial["r_ins"][0])[0],
        bill_id32=fx3_partial["bill_ids"][0],
        spec_hash32=fx3_partial["spec_hashes"][0],
        ret_hash32=ret_hashes[0],
        tx_hex="1e" * 32,
        index=0,
    )

    # ------------------------------------------------------------------
    # All 27 Scenarios: (name, expect_ok, ctx, check_fn)
    # ------------------------------------------------------------------
    scenarios: list[tuple[str, bool, dict, object]] = [
        # === 10 POSITIVE SCENARIOS ===
        (
            "v18_3cycle_partial_leader_in0",
            True,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={p.hex() for p in fx3_partial["delta_r_pts"]},
                min_cor_count=128,
            ),
        ),
        (
            "v18_3cycle_partial_follower_in1",
            True,
            _ctx(
                self_box=fx3_partial["in_boxes"][1],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=fx3_partial["follower_exts"][0],
            ),
            lambda v: assert_sigma_prop_exact(v, min_cor_count=64),
        ),
        (
            "v18_3cycle_partial_follower_in2",
            True,
            _ctx(
                self_box=fx3_partial["in_boxes"][2],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=fx3_partial["follower_exts"][1],
            ),
            lambda v: assert_sigma_prop_exact(v, min_cor_count=64),
        ),
        (
            "v18_3cycle_100pct_wipeout_leader_in0",
            True,
            _ctx(
                self_box=fx3_wipeout["in_boxes"][0],
                inputs=fx3_wipeout["inputs"],
                outputs=fx3_wipeout["outputs"],
                extension=fx3_wipeout["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={p.hex() for p in fx3_wipeout["delta_r_pts"]},
                min_cor_count=64,
            ),
        ),
        (
            "v18_3cycle_100pct_wipeout_follower_in1",
            True,
            _ctx(
                self_box=fx3_wipeout["in_boxes"][1],
                inputs=fx3_wipeout["inputs"],
                outputs=fx3_wipeout["outputs"],
                extension=fx3_wipeout["follower_exts"][0],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=True),
        ),
        (
            "v18_4cycle_10m_mixed_leader_in0",
            True,
            _ctx(
                self_box=fx4_10m["in_boxes"][0],
                inputs=fx4_10m["inputs"],
                outputs=fx4_10m["outputs"],
                extension=fx4_10m["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={p.hex() for p in fx4_10m["delta_r_pts"]},
                min_cor_count=128,
            ),
        ),
        (
            "v18_4cycle_10m_mixed_surviving_follower_in1",
            True,
            _ctx(
                self_box=fx4_10m["in_boxes"][1],
                inputs=fx4_10m["inputs"],
                outputs=fx4_10m["outputs"],
                extension=fx4_10m["follower_exts"][0],
            ),
            lambda v: assert_sigma_prop_exact(v, min_cor_count=64),
        ),
        (
            "v18_4cycle_10m_mixed_extinguished_follower_in2",
            True,
            _ctx(
                self_box=fx4_10m["in_boxes"][2],
                inputs=fx4_10m["inputs"],
                outputs=fx4_10m["outputs"],
                extension=fx4_10m["follower_exts"][1],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=True),
        ),
        (
            "v18_action1_coop_bilateral_extinguish",
            True,
            _ctx(
                self_box=single_box,
                inputs=[single_box, single_sponsor],
                outputs=[single_ret_out, single_fee_out],
                extension={"0": sigma_byte(1)},
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={party_a.pubkey.hex(), party_b.pubkey.hex()},
            ),
        ),
        (
            "v18_action1_maturity_collateral_release",
            True,
            _ctx(
                self_box=single_box,
                inputs=[single_box, single_sponsor],
                outputs=[single_ret_out, single_fee_out],
                extension={"0": sigma_byte(1)},
                height=maturity_h,
            ),
            lambda v: assert_sigma_prop_exact(v, exact_single_dlog=party_b.pubkey.hex()),
        ),
        (
            "v18_8cycle_max_k_leader_in0",
            True,
            _ctx(
                self_box=fx8_max["in_boxes"][0],
                inputs=fx8_max["inputs"],
                outputs=fx8_max["outputs"],
                extension=fx8_max["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={p.hex() for p in fx8_max["delta_r_pts"]},
                min_cor_count=128,
            ),
        ),
        (
            "v18_8cycle_max_k_follower_in7",
            True,
            _ctx(
                self_box=fx8_max["in_boxes"][7],
                inputs=fx8_max["inputs"],
                outputs=fx8_max["outputs"],
                extension=fx8_max["follower_exts"][6],
            ),
            lambda v: assert_sigma_prop_exact(v, min_cor_count=64),
        ),
        # === 18 HOSTILE EXPLOIT REJECTIONS ===
        (
            "adv1_delta_zero_noop_spam",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=adv1_outs + [fx3_partial["fee_box"]],
                extension={
                    "0": sigma_byte(0),
                    "1": sigma_int(3),
                    "2": sigma_group_element(c_zero),
                    "3": sigma_coll_group_element(adv1_drs),
                    "4": sigma_coll_group_element(bits_zero),
                    "5": sigma_coll_group_element(adv1_out0_bits),
                },
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv2_negative_residual_underflow",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][2],
                inputs=fx3_partial["inputs"],
                outputs=adv2_outputs,
                extension={
                    "0": sigma_byte(0),
                    "1": sigma_int(2),
                    "4": sigma_coll_group_element(fake_pos_bits_neg),
                },
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv3_mismatched_delta_inflation",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=adv3_outputs,
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv4a_dropped_edge_broken_cycle",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=[fx3_partial["in_boxes"][0], fx3_partial["in_boxes"][1], broken_in2, fx3_partial["sponsor"]],
                outputs=[fx3_partial["out_boxes"][0], fx3_partial["out_boxes"][1], broken_out2, fx3_partial["fee_box"]],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv4b_bilateral_k2_cycle_rejected",
            False,
            _ctx(
                self_box=k2_in0,
                inputs=[k2_in0, k2_in1, fx3_partial["sponsor"]],
                outputs=[fx3_wipeout["out_boxes"][0], fx3_wipeout["out_boxes"][1], fx3_partial["fee_box"]],
                extension={
                    "0": sigma_byte(0),
                    "1": sigma_int(2),
                    "2": sigma_group_element(c_delta_400k),
                    "3": sigma_coll_group_element(fx3_partial["delta_r_pts"][:2]),
                    "4": sigma_coll_group_element(build_range64_bits(399_999, r_d400)),
                },
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv5a_duplicate_node_figure8_replay",
            False,
            _ctx(
                self_box=fx4_10m["in_boxes"][0],
                inputs=[fx4_10m["in_boxes"][0], fig8_in1, fig8_in2, fx4_10m["in_boxes"][3], fx4_10m["sponsor"]],
                outputs=fx4_10m["outputs"],
                extension=fx4_10m["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv5b_duplicate_bill_id_replay",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=[fx3_partial["in_boxes"][0], dup_bid_in1, fx3_partial["in_boxes"][2], fx3_partial["sponsor"]],
                outputs=[fx3_partial["out_boxes"][0], dup_bid_out1, fx3_partial["out_boxes"][2], fx3_partial["fee_box"]],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv6_unauthenticated_fake_bill_injection",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=[fx3_partial["in_boxes"][0], unauth_in1, fx3_partial["in_boxes"][2], fx3_partial["sponsor"]],
                outputs=[fx3_partial["out_boxes"][0], unauth_out1, fx3_partial["out_boxes"][2], fx3_partial["fee_box"]],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv7_blinding_factor_cheat",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=adv7_ext,
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv8a_erg_collateral_siphon",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=adv8a_outputs,
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv8b_excessive_miner_fee_siphon",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=adv8b_inputs,
                outputs=adv8b_outputs,
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv9a_fake_extinguish_wrong_return_script",
            False,
            _ctx(
                self_box=fx3_wipeout["in_boxes"][0],
                inputs=fx3_wipeout["inputs"],
                outputs=adv9a_outputs,
                extension=fx3_wipeout["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv9b_extinguish_auth_token_escape",
            False,
            _ctx(
                self_box=fx3_wipeout["in_boxes"][0],
                inputs=adv9b_inputs,
                outputs=adv9b_outputs,
                extension=fx3_wipeout["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv10_forged_range_bit_commitment",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][1],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=adv10_fext,
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv11_spoofed_follower_non_v18_leader",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=adv11_inputs,
                outputs=adv11_outputs,
                extension={"0": sigma_byte(0), "1": sigma_int(1), "4": sigma_coll_group_element(fx3_partial["out_bits"][0])},  # type: ignore[arg-type]
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv12_self_loop_obligation",
            False,
            _ctx(
                self_box=self_loop_in0,
                inputs=adv12_inputs,
                outputs=fx3_partial["outputs"],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv13_cross_action_leader_hijack",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=[single_ret_out, single_fee_out],
                extension=adv13_ext,
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv14_exceeds_max_k8_rejected",
            False,
            _ctx(
                self_box=fx9_over["in_boxes"][0],
                inputs=fx9_over["inputs"],
                outputs=fx9_over["outputs"],
                extension=fx9_over["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv15_identity_point_r4_blocked",
            False,
            _ctx(
                self_box=identity_r4_box,
                inputs=[identity_r4_box, single_sponsor],
                outputs=[single_ret_out, single_fee_out],
                extension={"0": sigma_byte(1)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
    ]

    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-v18-vm-") as tmp:
        tp = pathlib.Path(tmp)
        (tp / "data").mkdir(parents=True, exist_ok=True)
        conf_path = tp / "offline.conf"
        conf_path.write_text(
            f"""
ergo {{
  directory = "{(tp / 'data').as_posix()}"
  node {{
    mining = false
    offlineGeneration = true
    useExternalMiner = false
  }}
}}
scorex {{
  network {{
    bindAddress = "127.0.0.1:{P2P_PORT}"
    knownPeers = []
    maxConnections = 0
  }}
  restApi {{
    bindAddress = "127.0.0.1:{API_PORT}"
    apiKeyHash = "{api_key_hash}"
  }}
}}
""".strip(),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            ["java", "-Xmx1G", "-jar", str(ERGO_JAR), "--mainnet", "-c", str(conf_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            ready = False
            deadline = time.monotonic() + 45.0
            node_version = ""
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    print(f"ERGO_NODE_EXITED_EARLY code={proc.returncode}", file=sys.stderr)
                    return 2
                st, info = http_json("GET", "/info", timeout=3.0)
                if st == 200 and isinstance(info, dict):
                    node_version = str(info.get("appVersion") or "").strip()
                    if node_version != "6.0.8":
                        print(f"ERROR: expected Ergo appVersion 6.0.8, got {node_version!r}", file=sys.stderr)
                        return 2
                    ready = True
                    break
                time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo 6.0.8 offline VM did not boot", file=sys.stderr)
                return 2

            results = []
            passed = 0
            adv_rejected = 0
            for name, expect_ok, ctx, check_fn in scenarios:
                if expect_ok:
                    assert_fixture_balanced(ctx)
                payload = {"script": v18_src, "env": {}, "namedConstants": {}, "treeVersion": 1, "context": ctx}
                st, resp = http_json("POST", "/script/executeWithContext", payload)
                if st != 200 or not isinstance(resp, dict):
                    print(f"FAIL {name}: HTTP {st} {resp}")
                    return 1
                val = resp["value"]
                cost = int(resp["cost"])
                ok = bool(check_fn(val))
                if ok:
                    passed += 1
                    if not expect_ok:
                        adv_rejected += 1
                print(f"[{'PASS' if ok else 'FAIL'}] {name:48s} cost={cost:6d} -> {sigma_kind(val)}")
                results.append(
                    {
                        "name": name,
                        "expect_ok": expect_ok,
                        "passed": ok,
                        "cost": cost,
                        "sigma_result": sigma_kind(val),
                    }
                )
                if not ok:
                    return 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()

    report = {
        "schema": "valun-v18-cycle-netting-vm-proofs/1",
        "compiler": f"ergo-{node_version} (unmodified sigmastate /script/executeWithContext, treeVersion=1)",
        "nums_pedersen_h_hex": NUMS_H_HEX,
        "neg_h_hex": "034afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53",
        "range_bit_width": V18_RANGE_BITS,
        "range_unit_scale": V18_UNIT_SCALE,
        "contract": {
            "file": "v18_zk_cycle_netting.es",
            "ergo_tree_bytes": v18_meta["ergo_tree_bytes"],
            "ergo_tree_blake2b256": v18_meta["ergo_tree_blake2b256"],
            "p2s_address": v18_meta["p2s_address"],
        },
        "cases_total": len(results),
        "cases_passed": passed,
        "positive_cases": passed - adv_rejected,
        "adversarial_rejections": adv_rejected,
        "results": results,
    }
    PROOFS_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for fname in ("v18_zk_cycle_netting.es", "V18_CYCLE_NETTING_VM_PROOFS.json", "COMPILED_MANIFEST.json"):
        shutil.copy2(CONTRACTS_DIR / fname, PKG_DATA / fname)
    # Remove any stray ergo.log produced by Ergo JVM in repo root
    for stray in (ROOT / "ergo.log", CONTRACTS_DIR / "ergo.log"):
        if stray.exists():
            stray.unlink()
    print(f"\nVERIFIED {passed}/{len(results)} V18 CYCLE NETTING VM PROOFS ({adv_rejected} ADVERSARIAL EXPLOITS REJECTED, Range{V18_RANGE_BITS})!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
