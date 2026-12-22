"""V20 reciprocal bill clearing on authenticated UTXOs. Amounts are nanoERG.

The bilateral route needs overlapping grace windows. After a freeze, a bank
instead registers its claim and funds an action 8 deposit before its own
deadline. A maturity ladder addresses timing only. Check actual liquidity too.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, replace
from importlib.resources import files

from . import frost_threshold as frost
from .cbor import blake2b256
from .ergo_mainnet import (
    b58decode,
    decode_sigma_coll_group_element,
    decode_sigma_coll_long,
    decode_sigma_group_element,
)
from .ergo_sigma_prover import tx_bytes_to_sign
from .ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    compute_ergo_box_id,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
    sigma_long,
)
from .monetary_equilibrium import (
    DEFAULT_EQUILIBRIUM_POLICY,
    MAX_SINGLE_PEER_INTERBANK_RATIO,
    MonetaryEquilibriumPolicy,
    validate_interbank_peer_exposure,
)
from .schnorr import _point_add, _point_mul, decode_point, encode_point
from .v20_microkernel import (
    V20_CONTRACTS,
    V20_CREDIT_SLOT4_CONTRACT,
    V20_GRACE_BLOCKS,
    V20_MAX_FACE_NANOERG,
    V20_MAX_MATURITY,
    V20_OPTION_DEFER_BLOCKS,
    V20_PAD,
    V20_SURETY_SLOT3_CONTRACT,
    V20_VAULT_LIMIT,
    _bounded,
    decompose_shifted_24,
    load_v20_all_covenant_metadata,
    load_v20_covenant_metadata,
    quota_transition,
)
from .zk_privacy import H_POINT, _point_sub

V20_STAGGER_MIN_BLOCKS = 2 * V20_GRACE_BLOCKS + V20_OPTION_DEFER_BLOCKS
PAIR = "v20_pair_clear.es"
KERNEL, UNDERWRITE, FREEZE, POOL, BILL = V20_CONTRACTS


def load_v20_pair_clear_metadata() -> dict:
    """Check the bundled source, serialized script, P2S address and VM size probe."""
    data = files("valun_core").joinpath("package_data")
    source = data.joinpath(PAIR).read_bytes()
    entry = json.loads(data.joinpath("V20_PAIR_CLEAR_VM_PROOFS.json").read_bytes())
    tree = bytes.fromhex(entry["ergo_tree_hex"])
    body = b"\x03" + tree
    if (
        entry["file"] != PAIR
        or not source.isascii()
        or hashlib.sha256(source).hexdigest() != entry["source_sha256"]
        or blake2b256(tree).hex() != entry["ergo_tree_blake2b256"]
        or b58decode(entry["p2s_address"]) != body + blake2b256(body)[:4]
        or not 0 < len(tree) == entry["ergo_tree_bytes"] <= 1600
        or not len(tree) + 45
        == entry["worst_case_serialized_box_bytes"]
        == entry["probe"]["full_box_bytes"]
        <= 4096
        or entry["probe"]["result"]["value"] != {"op": -45, "condition": True}
    ):
        raise ValueError("inconsistent V20 pair clearing metadata")
    return entry


def validate_maturity_ladder(maturity_a: int, maturity_b: int) -> bool:
    """Require A's option registration to close by B's maturity.

    A's pool opens 7,200 blocks after maturity and closes 2,160 blocks later.
    Even settlement at close leaves B's full grace window for a funded action 8.
    """
    _bounded(maturity_a, 1, V20_MAX_MATURITY, "maturity A")
    _bounded(maturity_b, 1, V20_MAX_MATURITY, "maturity B")
    if maturity_b - maturity_a < V20_STAGGER_MIN_BLOCKS:
        raise ValueError("insufficient stagger, require a pre-deadline reserve bridge")
    return True


def _reserve(value: int, floor: int, live: int) -> None:
    _bounded(floor, 2 * V20_PAD, V20_VAULT_LIMIT, "floor")
    _bounded(value, floor, V20_VAULT_LIMIT, "vault value")
    _bounded(live, 1, 32, "live")


def _cover(value: int, floor: int, live: int) -> None:
    if value - floor < (live - 1) * V20_MAX_FACE_NANOERG:
        raise ValueError("insufficient reserve for remaining bills")


def check_interbank_peer_exposure_cap(
    *,
    peer_exposure_nanoerg: int,
    total_reserve_nanoerg: int,
    maturity_a: int | None = None,
    maturity_b: int | None = None,
    max_peer_exposure_ratio: float | None = None,
    policy: MonetaryEquilibriumPolicy = DEFAULT_EQUILIBRIUM_POLICY,
) -> dict[str, object]:
    """Enforce Swarm B's single-peer interbank exposure cap (default 20%) and 9,360-block stagger."""
    if not isinstance(policy, MonetaryEquilibriumPolicy):
        raise ValueError("policy must be a MonetaryEquilibriumPolicy")
    effective_policy = (
        policy
        if max_peer_exposure_ratio is None
        else replace(policy, max_single_peer_interbank_ratio=max_peer_exposure_ratio)
    )
    return validate_interbank_peer_exposure(
        peer_exposure_nanoerg=peer_exposure_nanoerg,
        total_reserve_nanoerg=total_reserve_nanoerg,
        maturity_a=maturity_a,
        maturity_b=maturity_b,
        policy=effective_policy,
    )


def check_zero_contagion_reserve_bridge(
    *,
    maturity_b: int,
    height: int,
    value_b: int,
    floor_b: int,
    live_b: int,
    face_b: int,
    sponsor_value: int,
    peer_exposure_nanoerg: int | None = None,
    total_reserve_nanoerg: int | None = None,
    max_peer_exposure_ratio: float | None = None,
) -> int:
    """Return B's post-redemption box value for a timely funded action 8.

    Supply the full P2PK input including its miner fee. Count only funds
    available at inclusion. A later redemption must also precede B's deadline.
    Optionally enforces Swarm B's single-peer interbank exposure cap (default
    20%) when peer_exposure_nanoerg and total_reserve_nanoerg are provided.
    """
    _bounded(maturity_b, 1, V20_MAX_MATURITY, "maturity B")
    _bounded(height, 0, maturity_b + V20_GRACE_BLOCKS - 1, "deposit height")
    _reserve(value_b, floor_b, live_b)
    decompose_shifted_24(face_b)
    _bounded(sponsor_value, V20_PAD, V20_VAULT_LIMIT - value_b + V20_PAD, "sponsor value")
    if (
        peer_exposure_nanoerg is not None
        or total_reserve_nanoerg is not None
        or max_peer_exposure_ratio is not None
    ):
        if peer_exposure_nanoerg is None or total_reserve_nanoerg is None:
            raise ValueError(
                "peer_exposure_nanoerg and total_reserve_nanoerg are both required "
                "when enforcing single-peer interbank exposure"
            )
        check_interbank_peer_exposure_cap(
            peer_exposure_nanoerg=peer_exposure_nanoerg,
            total_reserve_nanoerg=total_reserve_nanoerg,
            max_peer_exposure_ratio=max_peer_exposure_ratio,
        )
    after = value_b + sponsor_value - V20_PAD - face_b
    _cover(after, floor_b, live_b)
    return after


def compute_bilateral_clearing(
    u: int,
    v: int,
    *,
    value_a: int,
    value_b: int,
    floor_a: int,
    floor_b: int,
    live_a: int,
    live_b: int,
) -> tuple[int, int]:
    """Return full successor values (A, B). A issued u and B issued v."""
    decompose_shifted_24(u)
    decompose_shifted_24(v)

    def leg(value, floor, live, delta):
        _reserve(value, floor, live)
        out = _bounded(value + delta, floor, V20_VAULT_LIMIT, "successor value")
        if delta < 0:
            _cover(out, floor, live)
        return out

    return leg(value_a, floor_a, live_a, v - u), leg(value_b, floor_b, live_b, u - v)


@dataclass(frozen=True)
class PairOpening:
    """Public face values and compressed blinding points in sidecar extension order."""

    u: int
    v: int
    rx: bytes
    ry: bytes


def _check_box(box: dict, height: int) -> None:
    """Bind the supplied register and asset data to the referenced UTXO."""
    _bounded(box["creationHeight"], 0, height, "creation height")
    _bounded(box["index"], 0, 32767, "output index")
    _bounded(box["value"], 1, V20_VAULT_LIMIT, "value")
    for token in box["assets"]:
        _bounded(token["amount"], 1, 33, "token amount")
    actual = compute_ergo_box_id(
        value=box["value"],
        ergo_tree_hex=box["ergoTree"],
        creation_height=box["creationHeight"],
        assets=box["assets"],
        registers=box["additionalRegisters"],
        tx_id_hex=box["transactionId"],
        index=box["index"],
    )
    if actual.hex() != box["boxId"]:
        raise ValueError("input box ID mismatch")


def _candidate(tree: str, value: int, height: int) -> dict:
    return {
        "ergoTree": tree,
        "value": value,
        "creationHeight": height,
        "assets": [],
        "additionalRegisters": {},
    }


def plan_bilateral_clearing(inputs: Sequence[dict], opening: PairOpening, height: int) -> dict:
    """Validate six REST boxes in spend order and build an unsigned Ergo transaction.

    The caller authenticates genesis and current UTXO membership. No blinding
    scalar or signing share is needed to check the two public face equations.
    """
    _bounded(height, 0, (1 << 31) - 1, "height")
    a, module, b, x, y, sponsor = inputs
    manifest = load_v20_all_covenant_metadata()
    kernel = manifest[KERNEL]["ergo_tree_hex"]
    if a["ergoTree"] != kernel or b["ergoTree"] != kernel:
        raise ValueError("expected two live V20 vaults")
    meta = load_v20_pair_clear_metadata()
    if module["ergoTree"] != meta["ergo_tree_hex"] or module["value"] != 2 * V20_PAD:
        raise ValueError("wrong sidecar")
    if module["assets"] or module["additionalRegisters"]:
        raise ValueError("sidecar must be tokenless and registerless")
    fund_key = bytes.fromhex(sponsor["ergoTree"])[3:]
    if (
        sponsor["ergoTree"] != p2pk_ergo_tree_hex(fund_key)
        or sponsor["assets"]
        or sponsor["value"] != V20_PAD
    ):
        raise ValueError("expected exact P2PK fee sponsor")
    if any(note["ergoTree"] != manifest[BILL]["ergo_tree_hex"] for note in (x, y)):
        raise ValueError("wrong bill script")
    for box in (a, b, x, y):
        if set(box["additionalRegisters"]) != {"R4", "R5", "R6", "R7", "R8", "R9"}:
            raise ValueError("incomplete V20 registers")
    for box in inputs:
        _check_box(box, height)
    if len({box["boxId"] for box in inputs}) != 6:
        raise ValueError("duplicate input")
    if (
        any(len(bank["assets"]) != 2 for bank in (a, b))
        or len({bytes.fromhex(t["tokenId"]) for bank in (a, b) for t in bank["assets"]}) != 4
    ):
        raise ValueError("expected four distinct singleton and auth token IDs")

    def pin(name):
        return bytes.fromhex(manifest[name]["ergo_tree_blake2b256"])

    table = (
        pin(UNDERWRITE)
        + pin(FREEZE)
        + bytes.fromhex(meta["ergo_tree_blake2b256"])
        + pin(V20_SURETY_SLOT3_CONTRACT)
        + pin(V20_CREDIT_SLOT4_CONTRACT)
    )

    def read_bank(bank):
        regs = bank["additionalRegisters"]
        if (
            regs["R7"] != sigma_coll_byte(table)
            or regs["R8"] != sigma_coll_byte(pin(BILL))
            or regs["R9"] != sigma_coll_byte(pin(POOL))
        ):
            raise ValueError("unexpected V20 policy pins")
        keys = decode_sigma_coll_group_element(regs["R4"])
        terms = decode_sigma_coll_long(regs["R5"])
        if (
            len(keys) != 3
            or sigma_coll_group_element(keys) != regs["R4"]
            or len(terms) != 6
            or sigma_coll_long(terms) != regs["R5"]
        ):
            raise ValueError("invalid vault keys or terms")
        _, maturity, live, epoch, gross, quota = terms
        _bounded(maturity, 1, V20_MAX_MATURITY, "maturity")
        _bounded(height, maturity, maturity + V20_GRACE_BLOCKS - 1, "clearing height")
        next_epoch, next_gross, next_live = quota_transition(height, epoch, gross, quota, live, -1)
        nft, auth = bank["assets"]
        if nft["amount"] != 1 or auth["amount"] != 33 - live:
            raise ValueError("wrong singleton or auth supply")
        return (
            keys[1],
            terms,
            [terms[0], maturity, next_live, next_epoch, next_gross, quota],
        )

    ha, ma, next_a = read_bank(a)
    hb, mb, next_b = read_bank(b)
    if ha == hb:
        raise ValueError("hot keys must differ")
    u, v = opening.u, opening.v
    va, vb = compute_bilateral_clearing(
        u,
        v,
        value_a=a["value"],
        value_b=b["value"],
        floor_a=ma[0],
        floor_b=mb[0],
        live_a=ma[2],
        live_b=mb[2],
    )

    def retire(bank, next_terms, note, holder, face, mask, out_value):
        nft, auth = bank["assets"]
        r = note["additionalRegisters"]
        if (
            note["value"] != 2 * V20_PAD
            or r["R4"] != sigma_long(next_terms[1])
            or r["R5"] != sigma_group_element(holder)
            or r["R8"] != sigma_coll_byte(bytes.fromhex(nft["tokenId"]))
            or note["assets"] != [{"tokenId": auth["tokenId"], "amount": 1}]
        ):
            raise ValueError("wrong bill provenance, cross-holder, pad or maturity")
        commitment = _point_add(_point_mul(face, H_POINT), decode_point(mask))
        if r["R6"] != sigma_group_element(encode_point(commitment)):
            raise ValueError("bill opening mismatch")
        regs = bank["additionalRegisters"].copy()
        liability = decode_point(decode_sigma_group_element(regs["R6"]))
        regs["R5"] = sigma_coll_long(next_terms)
        regs["R6"] = sigma_group_element(encode_point(_point_sub(liability, commitment)))
        out = _candidate(kernel, out_value, height)
        out["additionalRegisters"] = regs
        out["assets"] = [nft.copy(), dict(auth, amount=auth["amount"] + 1)]
        return out

    outputs = [
        retire(a, next_a, x, hb, u, opening.rx, va),
        _candidate(module["ergoTree"], module["value"], height),
        retire(b, next_b, y, ha, v, opening.ry, vb),
        _candidate(p2pk_ergo_tree_hex(hb), x["value"], height),
        _candidate(p2pk_ergo_tree_hex(ha), y["value"], height),
        _candidate(ERGO_MINER_FEE_TREE_HEX, V20_PAD, height),
    ]
    refs = [{"boxId": b["boxId"], "extension": {"0": sigma_byte(2)}} for b in inputs]
    refs[1]["extension"].update(
        {
            "1": sigma_long(u),
            "2": sigma_long(v),
            "3": sigma_group_element(opening.rx),
            "4": sigma_group_element(opening.ry),
        }
    )
    refs[5]["extension"] = {}
    return {"inputs": refs, "dataInputs": [], "outputs": outputs}


def sign_bilateral_bills(
    inputs: Sequence[dict],
    opening: PairOpening,
    height: int,
    bank_a: tuple[frost.Coordinator, frost.Proposal],
    bank_b: tuple[frost.Coordinator, frost.Proposal],
) -> dict[int, frost.SignedProof]:
    """Sign the two bill DLogs with independent 2-of-3 hot groups.

    Returns proofs indexed by input (3 uses B, 4 uses A). These standalone
    challenges cannot be spliced into the four-leaf AND at input 1.
    The sponsor and that joint statement need their own proofs.
    """
    message = tx_bytes_to_sign(plan_bilateral_clearing(inputs, opening, height))
    if bank_a[1].network != bank_b[1].network:
        raise ValueError("different networks")
    # Check both approvals before either coordinator reserves a nonce.
    for bank, (coordinator, proposal) in ((inputs[0], bank_a), (inputs[2], bank_b)):
        group = coordinator.group
        proposal.check_context(group.context)
        if (
            group.context.role != frost.ROLE_HOT
            or group.key != decode_sigma_coll_group_element(bank["additionalRegisters"]["R4"])[1]
            or proposal.vault_nft.hex() != bank["assets"][0]["tokenId"]
            or proposal.parent_box_id.hex() != bank["boxId"]
            or proposal.unsigned_tx_hash != blake2b256(message)
        ):
            raise ValueError("unbound bilateral signing request")
    return {
        3: bank_b[0].sign_dlog(bank_b[1], message),
        4: bank_a[0].sign_dlog(bank_a[1], message),
    }
