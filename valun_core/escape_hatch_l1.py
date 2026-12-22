"""Offline recovery of timed, token-authenticated ERG bills. No wallet or node access."""

from __future__ import annotations

import json
from importlib.resources import files

from .cbor import blake2b256
from .ergo_mainnet import (
    decode_sigma_coll_byte, decode_sigma_coll_group_element, decode_sigma_coll_long,
    decode_sigma_group_element,
)
from .ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX, MIN_OPERATING_FLOOR_NANOERG, p2pk_ergo_tree_hex,
    sigma_byte, sigma_coll_long, sigma_group_element, sigma_long,
)
from .schnorr import G, N, _point_mul, decode_point, encode_point, validate_pubkey
from .zk_privacy import ESCAPE_GRACE_BLOCKS, _point_sub, pedersen_verify_opening

BANKS = {
    15: "v15_zk_solvency_vault.es",
    16: "v16_dark_pool_clearing_bank.es",
    17: "v17_btc_spv_batch_dark_bank.es",
}
BILLS = {15: "v15_zk_dark_pool_bill.es", 16: "v15_zk_dark_pool_bill.es",
         17: "v17_batchable_dark_pool_bill.es"}
MAX_FEE = 1_500_000


def _trees() -> dict:
    path = files("valun_core").joinpath("package_data", "COMPILED_MANIFEST.json")
    return json.loads(path.read_text(encoding="utf-8"))["contracts"]


def build_unilateral_settlement(
    *, vault: dict, bill: dict, vault_nft_id: str, auth_id: str, bearer_pk: bytes,
    value: int, blinding: int, height: int, fee: int = 1_000_000,
    funding: dict | None = None,
) -> dict:
    """Build unsigned Action 7 + Path 4 from the two current UTXOs.

    Pin both IDs from the accepted terms. A third, token-free bearer P2PK
    input may top up the bill deposit for fees. The two covenant inputs
    need ordered CAND witnesses (bearer secret, blinding), never a bank key.
    """
    trees = _trees()
    if not 0 <= height < 1 << 31 or not 0 < value < 1 << 63:
        raise ValueError("height or face outside consensus bounds")
    version = next((v for v, name in BANKS.items() if vault["ergoTree"] == trees[name]["ergo_tree_hex"]), None)
    if version is None or bill["ergoTree"] != trees[BILLS[version]]["ergo_tree_hex"]:
        raise ValueError("unexpected vault or bill script")
    assets = vault["assets"]
    if (len(assets) != 2 or vault_nft_id == auth_id or
            assets[0] != {"tokenId": vault_nft_id, "amount": 1} or
            assets[1]["tokenId"] != auth_id or not 1 <= assets[1]["amount"] < (1 << 63) - 1 or
            bill["assets"] != [{"tokenId": auth_id, "amount": 1}]):
        raise ValueError("invalid vault identity or bill authentication")

    vr, br = vault["additionalRegisters"], bill["additionalRegisters"]
    pins = decode_sigma_coll_byte(vr["R7"])
    if (len(pins) != (96 if version == 17 else 32) or
            pins[:32] != blake2b256(bytes.fromhex(bill["ergoTree"])) or
            len(decode_sigma_coll_byte(vr["R4"])) != (66 if version == 15 else 99) or
            (version != 15 and len(decode_sigma_coll_byte(vr["R8"])) != 32)):
        raise ValueError("invalid vault layout or bill pin")
    terms = decode_sigma_coll_byte(br["R8"])
    maturity = int.from_bytes(terms[:8], "big", signed=True)
    if len(terms) != 32 or maturity <= 0 or not maturity + ESCAPE_GRACE_BLOCKS <= height < 1 << 31:
        raise ValueError("missing maturity or settlement window closed")
    if (decode_sigma_group_element(br["R5"]) != bearer_pk or
            len(decode_sigma_coll_byte(br["R4"])) != 33 or
            len(decode_sigma_coll_group_element(br["R7"])) != 4 or
            len(decode_sigma_coll_byte(br["R9"])) < 72):
        raise ValueError("invalid bill or bearer")
    commitment = decode_sigma_group_element(br["R6"])
    if value <= 0 or not 0 < blinding < N or not pedersen_verify_opening(commitment, value, blinding):
        raise ValueError("invalid opening")

    meta = decode_sigma_coll_long(vr["R5"])
    active = 2 if version == 15 else 3
    if (len(meta) != {15: 4, 16: 6, 17: 7}[version] or meta[active] <= 0 or
            not 0 <= meta[active + 1] < (1 << 63) - 1):
        raise ValueError("no active authenticated bill")
    remaining = vault["value"] - value
    if remaining < max(meta[0], MIN_OPERATING_FLOOR_NANOERG):
        raise ValueError("insufficient reserves above floor")
    meta[active] -= 1
    meta[active + 1] += 1
    liability = _point_sub(decode_point(decode_sigma_group_element(vr["R6"])), decode_point(commitment))
    # Sigma serializes the group identity as 33 zero bytes.
    new_r6 = sigma_group_element(encode_point(liability)) if liability else "07" + "00" * 33
    new_regs = dict(vr, R5=sigma_coll_long(meta), R6=new_r6)
    new_assets = [dict(assets[0]), dict(assets[1], amount=assets[1]["amount"] + 1)]
    recipient = p2pk_ergo_tree_hex(bearer_pk)
    ext = {"1": sigma_group_element(encode_point(_point_mul(blinding, G))), "2": sigma_long(value)}
    inputs = [{"boxId": box["boxId"], "extension": {"0": sigma_byte(action), **ext}}
              for box, action in ((vault, 7), (bill, 4))]
    change = bill["value"] - fee
    if funding is not None:
        if (funding["assets"] or funding["ergoTree"] != recipient or
                funding["boxId"] in (vault["boxId"], bill["boxId"])):
            raise ValueError("funding must be a token-free bearer input")
        funding_val = funding.get("value")
        if type(funding_val) is not int or funding_val <= 0 or funding_val >= (1 << 63):
            raise ValueError("funding value must be a positive int64")
        change += funding_val
        inputs.append({"boxId": funding["boxId"], "extension": {}})
    if not 0 < fee <= MAX_FEE or change < 0:
        raise ValueError("invalid or unfunded miner fee")
    if 0 < change < 100_000:
        if fee + change <= MAX_FEE:
            fee += change
            change = 0
        else:
            raise ValueError("change output would be below minimum box value (100000 nanoERG)")

    def plain(tree: str, amount: int) -> dict:
        return {"value": amount, "ergoTree": tree, "creationHeight": height,
                "assets": [], "additionalRegisters": {}}

    outputs = [dict(plain(vault["ergoTree"], remaining), assets=new_assets, additionalRegisters=new_regs),
               plain(recipient, value), plain(ERGO_MINER_FEE_TREE_HEX, fee)]
    if change:
        outputs.append(plain(recipient, change))
    return {"inputs": inputs, "dataInputs": [], "outputs": outputs}


def verify_v18_creditor_cover(*, obligation: dict, creditor_pk: bytes, auth_id: str,
                              value: int, blinding: int, height: int) -> bool:
    """Check whether mature Action 1 returns at least this ERG face to the creditor.

    Caller must establish ERG denomination independently. V18 itself only
    returns collateral and supports obligations in unrelated units.
    """
    try:
        return _verify_v18_creditor_cover(obligation, creditor_pk, auth_id, value, blinding, height)
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


def _verify_v18_creditor_cover(obligation, creditor_pk, auth_id, value, blinding, height):
    r = obligation["additionalRegisters"]
    terms = decode_sigma_coll_long(r["R7"])
    tags = decode_sigma_coll_byte(r["R4"])
    validate_pubkey(tags[:33])
    recipient = bytes.fromhex(p2pk_ergo_tree_hex(creditor_pk))
    ret = decode_sigma_coll_byte(r["R8"])
    return (
        obligation["ergoTree"] == _trees()["v18_zk_cycle_netting.es"]["ergo_tree_hex"]
        and obligation["assets"] == [{"tokenId": auth_id, "amount": 1}]
        and len(terms) == 4 and 0 <= height < 1 << 31 and terms[0] <= height
        and terms[1] >= 1_000_000 and terms[2] >= 0
        and len(tags) == 66 and tags[33:] == creditor_pk and tags[:33] != creditor_pk
        and len(decode_sigma_coll_byte(r["R6"])) == 64
        and len(ret) in (32, 64) and ret[-32:] == blake2b256(recipient)
        and 0 < value <= obligation["value"] < 1 << 63 and 0 < blinding < N
        and pedersen_verify_opening(decode_sigma_group_element(r["R5"]), value, blinding)
    )
