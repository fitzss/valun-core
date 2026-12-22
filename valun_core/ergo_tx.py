"""Pure-Python Ergo Sigma-Constant Serializer & Unsigned Transaction Builder (Zero Runtime Deps).

Builds Ergo 6.0.8-compatible register encodings (`R4..R9`), context extension maps, P2PK ErgoTrees,
and complete unsigned Ergo transactions & `ErgoLikeContext` payloads for:
- `V03C` Bilateral Prepaid Channel (`v03c_prepaid_channel.es`)
- `V03R` Anti-Omission Shared Reserve (`v03r_anti_omission_reserve.es` — fast claim, short-circuited
  tracker-free direct claim at `HEIGHT >= M + 2160`, atomic cooperative `clear(i, x)`, top-up, retire)
- `V09` Acceptance House BillVault (`v09_acceptance_vault.es`)
- `V19` Mainnet Proof Boxes (Demo 1 backed box, Demo 2 `0.001 ERG` Scorex AVL+ anchor, Demo 3 atomic
  4-signer Customer Order + House Guarantee settlement tx)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .avl import SCOREX_EMPTY_DIGEST_HEX
from .cbor import RefKind, TypedRef33, blake2b256
from .schnorr import validate_pubkey

# Standard Ergo mainnet validationSettings hex (from Ergo 6.0.8 OpenAPI)
ERGO_VALIDATION_SETTINGS_HEX = (
    "10e8070001e9070001ea070001eb070001ec070001ed070001ee070001ef070001"
    "f0070001f1070001f2070001f3070001f4070001f5070001f6070001f7070001"
)
ERGO_MINER_FEE_TREE_HEX = (
    "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108"
    "cdeeac93b1a57304"
)
MIN_OPERATING_FLOOR_NANOERG = 2_000_000  # 0.002 ERG (V03R)
DEFAULT_TX_FEE_NANOERG = 1_000_000       # 0.001 ERG
ASSET_REF_ERG = b"\x00" + (b"\x00" * 32)  # 33-byte AssetRef33 for native ERG


# ---------------------------------------------------------------------------
# Ergo Sigma-Constant Binary Serialization (VLQ + ZigZag + Type Codes)
# ---------------------------------------------------------------------------

def vlq_encode(n: int) -> bytes:
    """Unsigned 7-bit little-endian variable-length quantity (Ergo Sigma VLQ)."""
    if n < 0:
        raise ValueError("vlq_encode requires non-negative integer")
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def zigzag_encode(n: int) -> int:
    """Signed integer ZigZag transform matching Ergo sigmastate DataSerializer."""
    return (n << 1) if n >= 0 else ((-n << 1) - 1)


def sigma_byte(val: int) -> str:
    """Serialize Ergo SByte constant (type code 0x02)."""
    if not (-128 <= val <= 127):
        raise ValueError(f"SByte out of range: {val}")
    return (bytes([0x02, val & 0xFF])).hex()


def sigma_int(val: int) -> str:
    """Serialize Ergo SInt constant (type code 0x04 + ZigZag VLQ)."""
    if not (-(1 << 31) <= val < (1 << 31)):
        raise ValueError(f"SInt out of range: {val}")
    return (bytes([0x04]) + vlq_encode(zigzag_encode(val))).hex()


def sigma_long(val: int) -> str:
    """Serialize Ergo SLong constant (type code 0x05 + ZigZag VLQ)."""
    if not (-(1 << 63) <= val < (1 << 63)):
        raise ValueError(f"SLong out of range: {val}")
    return (bytes([0x05]) + vlq_encode(zigzag_encode(val))).hex()


def sigma_big_int(val: int) -> str:
    """Serialize Ergo SBigInt constant (type code 0x06 + VLQ(len) + minimal signed two's-complement BE bytes)."""
    v = int(val)
    if v == 0:
        raw = b"\x00"
    else:
        nbytes = (v.bit_length() + 8) // 8
        raw = v.to_bytes(nbytes, "big", signed=True)
        # Strip redundant leading sign-extension bytes (minimal BigInteger.toByteArray() encoding)
        while len(raw) > 1 and (
            (raw[0] == 0x00 and (raw[1] & 0x80) == 0)
            or (raw[0] == 0xFF and (raw[1] & 0x80) != 0)
        ):
            raw = raw[1:]
    return (bytes([0x06]) + vlq_encode(len(raw)) + raw).hex()


def sigma_group_element(pubkey33: bytes) -> str:
    """Serialize Ergo SGroupElement constant (type code 0x07 + 33B compressed secp256k1 point)."""
    validate_pubkey(pubkey33)
    return (bytes([0x07]) + pubkey33).hex()


def sigma_coll_byte(data: bytes) -> str:
    """Serialize Ergo Coll[Byte] constant (type code 0x0e + VLQ length + bytes)."""
    return (bytes([0x0E]) + vlq_encode(len(data)) + data).hex()


def sigma_coll_int(values: list[int] | tuple[int, ...]) -> str:
    """Serialize Ergo Coll[Int] constant (type code 0x10 + VLQ length + ZigZag VLQ ints)."""
    out = bytearray([0x10])
    out.extend(vlq_encode(len(values)))
    for v in values:
        if not (-(1 << 31) <= v < (1 << 31)):
            raise ValueError(f"Coll[Int] item out of range: {v}")
        out.extend(vlq_encode(zigzag_encode(v)))
    return out.hex()


def sigma_coll_long(values: list[int] | tuple[int, ...]) -> str:
    """Serialize Ergo Coll[Long] constant (type code 0x11 + VLQ length + ZigZag VLQ longs)."""
    out = bytearray([0x11])
    out.extend(vlq_encode(len(values)))
    for v in values:
        if not (-(1 << 63) <= v < (1 << 63)):
            raise ValueError(f"Coll[Long] item out of range: {v}")
        out.extend(vlq_encode(zigzag_encode(v)))
    return out.hex()


def sigma_coll_group_element(pubkeys33: list[bytes] | tuple[bytes, ...]) -> str:
    """Serialize Ergo Coll[GroupElement] constant (type code 0x13 = 0x0c + 0x07 + VLQ length + 33B points)."""
    out = bytearray([0x13])
    out.extend(vlq_encode(len(pubkeys33)))
    for pk in pubkeys33:
        validate_pubkey(pk)
        out.extend(pk)
    return out.hex()


def sigma_avl_tree(
    digest33: bytes,
    *,
    tree_flags: int = 0x07,
    key_length: int = 32,
    value_length_opt: int | None = None,
) -> str:
    """Serialize Ergo AvlTree constant (type code 0x64)."""
    if len(digest33) != 33:
        raise ValueError("AvlTree digest must be 33 bytes")
    out = bytearray([0x64])
    out.extend(digest33)
    out.append(tree_flags & 0xFF)
    out.extend(vlq_encode(key_length))
    if value_length_opt is None:
        out.append(0x00)
    else:
        out.append(0x01)
        out.extend(vlq_encode(value_length_opt))
    return out.hex()


def p2pk_ergo_tree_hex(pubkey33: bytes) -> str:
    """Canonical 36-byte Ergo P2PK ErgoTree (`0008cd || pubkey33`)."""
    validate_pubkey(pubkey33)
    return "0008cd" + pubkey33.hex()


# ---------------------------------------------------------------------------
# V03C & V03R Signing Message & Roster Builders (100% Matching .es Contracts)
# ---------------------------------------------------------------------------

def v03c_voucher_message(
    channel_box_id: bytes,
    asset_ref33: bytes,
    payer_pubkey33: bytes,
    payee_pubkey33: bytes,
    amount: int,
    expiry_height: int,
) -> bytes:
    """Exact signing message verified by `contracts/v03c_prepaid_channel.es`."""
    if len(channel_box_id) != 32 or len(asset_ref33) != 33:
        raise ValueError("channel_box_id must be 32B and asset_ref33 must be 33B")
    validate_pubkey(payer_pubkey33)
    validate_pubkey(payee_pubkey33)
    channel_ref = TypedRef33(RefKind.CHANNEL, channel_box_id).to_bytes()
    return blake2b256(
        channel_ref
        + asset_ref33
        + payer_pubkey33
        + payee_pubkey33
        + amount.to_bytes(8, "big")
        + expiry_height.to_bytes(8, "big")
    )


def pack_v03r_roster(slots: list[tuple[bytes, int]]) -> bytes:
    """Pack K * 41-byte immutable V03R creditor roster: (creditorKey33 || creditLimit8 BE)."""
    if not (1 <= len(slots) <= 16):
        raise ValueError("V03R roster must have 1..16 slots")
    seen: set[bytes] = set()
    out = bytearray()
    for pk, limit in slots:
        validate_pubkey(pk)
        if pk in seen:
            raise ValueError("duplicate creditor pubkey in V03R roster")
        seen.add(pk)
        if limit < 0 or limit >= (1 << 63):
            raise ValueError(f"invalid credit limit {limit}")
        out.extend(pk)
        out.extend(limit.to_bytes(8, "big"))
    return bytes(out)


def build_v03r_descriptor(
    asset_ref33: bytes,
    tracker_ref33: bytes,
    cohort_id32: bytes,
) -> bytes:
    """Build 99-byte V03R R7 descriptor: 0x03 || AssetRef33(33B) || TrackerRef33(33B) || cohortId32(32B)."""
    if len(asset_ref33) != 33 or len(tracker_ref33) != 33 or len(cohort_id32) != 32:
        raise ValueError("descriptor fields must be 33B, 33B, 32B")
    desc = bytes([int(RefKind.RESERVE)]) + asset_ref33 + tracker_ref33 + cohort_id32
    assert len(desc) == 99
    return desc


def v03r_claim_message(
    reserve_nft_id32: bytes,
    asset_ref33: bytes,
    tracker_ref33: bytes,
    cohort_id32: bytes,
    issuer_pubkey33: bytes,
    creditor_pubkey33: bytes,
    total_debt: int,
    timestamp_ms: int,
) -> bytes:
    """Exact signing message verified by `contracts/v03r_anti_omission_reserve.es`."""
    if len(reserve_nft_id32) != 32 or len(asset_ref33) != 33 or len(tracker_ref33) != 33 or len(cohort_id32) != 32:
        raise ValueError("invalid V03R claim message field lengths")
    validate_pubkey(issuer_pubkey33)
    validate_pubkey(creditor_pubkey33)
    reserve_ref = TypedRef33(RefKind.RESERVE, reserve_nft_id32).to_bytes()
    return blake2b256(
        reserve_ref
        + asset_ref33
        + tracker_ref33
        + cohort_id32
        + issuer_pubkey33
        + creditor_pubkey33
        + total_debt.to_bytes(8, "big")
        + timestamp_ms.to_bytes(8, "big")
    )


# ---------------------------------------------------------------------------
# Ergo Box & ErgoLikeContext / Unsigned Transaction Builders
# ---------------------------------------------------------------------------

def serialize_ergo_box(
    *,
    value: int,
    ergo_tree_hex: str,
    creation_height: int,
    assets: list[dict[str, Any]] | None = None,
    registers: dict[str, str] | None = None,
    tx_id_hex: str = "11" * 32,
    index: int = 0,
) -> bytes:
    """Serialize an ErgoBox to exact Ergo consensus bytes (`ErgoBox.bytes`, bounded by MaxBoxSize = 4,096 B)."""
    out = bytearray()
    out.extend(vlq_encode(int(value)))
    out.extend(bytes.fromhex(ergo_tree_hex))
    out.extend(vlq_encode(int(creation_height)))
    toks = list(assets or [])
    out.extend(vlq_encode(len(toks)))
    for tok in toks:
        tid = bytes.fromhex(tok["tokenId"])
        if len(tid) != 32:
            raise ValueError("tokenId must be 32 bytes")
        out.extend(tid)
        out.extend(vlq_encode(int(tok["amount"])))
    regs = dict(registers or {})
    ordered_keys = sorted(regs.keys(), key=lambda k: int(k[1:]))
    out.extend(vlq_encode(len(ordered_keys)))
    for k in ordered_keys:
        out.extend(bytes.fromhex(regs[k]))
    tx_bytes = bytes.fromhex(tx_id_hex)
    if len(tx_bytes) != 32:
        raise ValueError("transactionId must be 32 bytes")
    out.extend(tx_bytes)
    out.extend(vlq_encode(int(index)))
    return bytes(out)


def compute_ergo_box_id(
    *,
    value: int,
    ergo_tree_hex: str,
    creation_height: int,
    assets: list[dict[str, Any]] | None = None,
    registers: dict[str, str] | None = None,
    tx_id_hex: str = "11" * 32,
    index: int = 0,
) -> bytes:
    """Compute exact 32-byte Ergo Mainnet ErgoBox.id = BLAKE2b256(ErgoBox.bytes)."""
    return blake2b256(
        serialize_ergo_box(
            value=value,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=creation_height,
            assets=assets,
            registers=registers,
            tx_id_hex=tx_id_hex,
            index=index,
        )
    )


def make_ergo_box(
    *,
    box_id_hex: str | None = None,
    value: int,
    ergo_tree_hex: str,
    creation_height: int,
    assets: list[dict[str, Any]] | None = None,
    registers: dict[str, str] | None = None,
    tx_id_hex: str | None = None,
    index: int = 0,
) -> dict[str, Any]:
    """Construct an Ergo 6.0.8 REST API `ErgoTransactionOutput` / `ErgoBox` JSON object with exact boxId."""
    tid = tx_id_hex or ("11" * 32)
    computed_id = compute_ergo_box_id(
        value=value,
        ergo_tree_hex=ergo_tree_hex,
        creation_height=creation_height,
        assets=assets,
        registers=registers,
        tx_id_hex=tid,
        index=index,
    ).hex()
    return {
        "boxId": box_id_hex if box_id_hex is not None else computed_id,
        "value": int(value),
        "ergoTree": ergo_tree_hex,
        "assets": list(assets or []),
        "creationHeight": int(creation_height),
        "additionalRegisters": dict(registers or {}),
        "transactionId": tid,
        "index": int(index),
    }


def make_ergo_like_context(
    *,
    height: int,
    boxes_to_spend: list[dict[str, Any]],
    outputs: list[dict[str, Any]],
    self_index: int = 0,
    extension: dict[str, str] | None = None,
    data_boxes: list[dict[str, Any]] | None = None,
    cost_limit: int = 1_000_000,
    timestamp_ms: int = 1_765_580_000_000,
) -> dict[str, Any]:
    """Build a complete Ergo 6.0.8 `/script/executeWithContext` `ErgoLikeContext` payload."""
    zero32 = "00" * 32
    miner_pk = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    empty_avl = {
        "digest": SCOREX_EMPTY_DIGEST_HEX,
        "treeFlags": 7,
        "keyLength": 32,
        "valueLength": None,
    }
    ext_map = dict(extension or {})
    inputs = [
        {
            "boxId": b["boxId"],
            "spendingProof": {
                "proofBytes": "",
                "extension": ext_map if idx == self_index else {},
            },
        }
        for idx, b in enumerate(boxes_to_spend)
    ]
    d_boxes = list(data_boxes or [])
    data_inputs = [{"boxId": db["boxId"]} for db in d_boxes]

    # Contracts only read HEIGHT (from preHeader), SELF, INPUTS, OUTPUTS, and dataInputs;
    # passing empty headers avoids synthetic header-id mismatch in ErgoLikeContext chain check.
    headers: list[dict[str, Any]] = []

    pre_header = {
        "timestamp": timestamp_ms,
        "version": 3,
        "nBits": 19857408,
        "height": height,
        "parentId": zero32,
        "votes": "000000",
        "minerPk": miner_pk,
    }

    spending_tx = {
        "id": blake2b256(f"tx-{height}-{self_index}".encode()).hex(),
        "inputs": inputs,
        "dataInputs": data_inputs,
        "outputs": outputs,
    }

    return {
        "lastBlockUtxoRoot": empty_avl,
        "headers": headers,
        "preHeader": pre_header,
        "dataBoxes": d_boxes,
        "boxesToSpend": boxes_to_spend,
        "spendingTransaction": spending_tx,
        "selfIndex": int(self_index),
        "extension": ext_map,
        "validationSettings": ERGO_VALIDATION_SETTINGS_HEX,
        "costLimit": int(cost_limit),
        "initCost": 0,
        "scriptVersion": 1,
    }


def build_v19_demo2_avl_anchor_output(
    *,
    anchor_pubkey33: bytes,
    avl_digest33: bytes,
    unsigned_round_hash32: bytes,
    evidence_manifest_hash32: bytes,
    epoch: int,
    prev_anchor_id32: bytes,
    tag_bytes: bytes = b"valun/v19/demo2",
    creation_height: int = 1_500_000,
) -> dict[str, Any]:
    """Build the 0.001 ERG (1,000,000 nanoERG) Scorex AVL+ anchor box output for V19 Demo 2."""
    if len(avl_digest33) != 33 or len(unsigned_round_hash32) != 32 or len(evidence_manifest_hash32) != 32:
        raise ValueError("invalid V19 Demo 2 anchor digest sizes")
    return {
        "value": 1_000_000,
        "ergoTree": p2pk_ergo_tree_hex(anchor_pubkey33),
        "assets": [],
        "creationHeight": int(creation_height),
        "additionalRegisters": {
            "R4": sigma_coll_byte(avl_digest33),
            "R5": sigma_coll_byte(unsigned_round_hash32),
            "R6": sigma_coll_byte(evidence_manifest_hash32),
            "R7": sigma_long(epoch),
            "R8": sigma_coll_byte(prev_anchor_id32),
            "R9": sigma_coll_byte(tag_bytes),
        },
    }


def build_v19_demo3_atomic_settlement_outputs(
    *,
    supplier_pubkey33: bytes,
    house_pubkey33: bytes,
    borrower_pubkey33: bytes,
    q_nanoerg: int,
    delivery_commitment32: bytes,
    creation_height: int,
    fee_nanoerg: int = DEFAULT_TX_FEE_NANOERG,
) -> list[dict[str, Any]]:
    """Build outputs for V19 Demo 3 single atomic 4-signer tx: 8q Supplier + 9q House + 7q $0-cap Borrower + fee."""
    return [
        {
            "value": 8 * q_nanoerg,
            "ergoTree": p2pk_ergo_tree_hex(supplier_pubkey33),
            "assets": [],
            "creationHeight": creation_height,
            "additionalRegisters": {},
        },
        {
            "value": 9 * q_nanoerg,
            "ergoTree": p2pk_ergo_tree_hex(house_pubkey33),
            "assets": [],
            "creationHeight": creation_height,
            "additionalRegisters": {},
        },
        {
            "value": 7 * q_nanoerg,
            "ergoTree": p2pk_ergo_tree_hex(borrower_pubkey33),
            "assets": [],
            "creationHeight": creation_height,
            "additionalRegisters": {"R4": sigma_coll_byte(delivery_commitment32)},
        },
        {
            "value": fee_nanoerg,
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": creation_height,
            "additionalRegisters": {},
        },
    ]


ERGO_MAX_BOX_BYTES = 4096


def worst_case_covenant_box_bytes(contract_name: str, ergo_tree_hex: str) -> int:
    """Compute exact worst-case serialized ErgoBox.bytes length for the bundled Valun covenants.

    Uses consensus-maximum VLQ encodings (`Long.MaxValue` value/token amounts/R5 longs,
    `Int.MaxValue` creationHeight, `index = 32767`, maximum register byte sizes per covenant ABI)
    so passing `<= 4096` guarantees the covenant can NEVER hit Ergo's `MaxBoxSize` consensus wall.
    """
    max_long = (1 << 63) - 1
    max_int = (1 << 31) - 1
    pk33 = bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    tok1 = [{"tokenId": "aa" * 32, "amount": 1}]
    tok2 = [{"tokenId": "aa" * 32, "amount": 1}, {"tokenId": "bb" * 32, "amount": max_long}]
    sigma_bigint_32 = "06" + vlq_encode(32).hex() + ("7f" + "ff" * 31)
    # AvlTree constant: type 0x64 + 33B digest + 1B flags + 4B keyLen + 1B optValLen(Some(96))
    sigma_avl_relay = "64" + ("aa" * 33) + "07" + vlq_encode(8).hex() + "01" + vlq_encode(96).hex()

    profiles: dict[str, tuple[list[dict[str, Any]], dict[str, str]]] = {
        "v03c_prepaid_channel.es": (
            tok1,
            {
                "R4": sigma_group_element(pk33),
                "R5": sigma_group_element(pk33),
                "R6": sigma_coll_byte(b"\xaa" * 32),
                "R7": sigma_long(max_long),
                "R8": sigma_long(max_long),
            },
        ),
        "v03r_anti_omission_reserve.es": (
            tok1,
            {
                "R4": sigma_group_element(pk33),
                "R5": sigma_group_element(pk33),
                "R6": sigma_coll_byte(b"\xaa" * 32),
                "R7": sigma_coll_byte(b"\xbb" * (16 * 32)),
                "R8": sigma_coll_long([max_long] * 16),
                "R9": sigma_coll_byte(b"\xcc" * 32),
            },
        ),
        "v09_acceptance_vault.es": (
            tok1,
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_coll_long([max_long] * 6),
                "R6": sigma_coll_byte(b"\xbb" * 32),
            },
        ),
        "v12_autonomous_bank_vault.es": (
            tok1,
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_coll_byte(b"\xbb" * 64),
                "R6": sigma_coll_long([max_long] * 6),
                "R7": sigma_coll_byte(b"\xcc" * 32),
            },
        ),
        "v12_discount_claim.es": (
            [],
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_coll_long([max_long] * 3),
                "R6": sigma_coll_byte(b"\xbb" * 32),
            },
        ),
        "v13_clearing_syndicate_pool.es": (
            tok2,
            {
                "R4": sigma_coll_byte(b"\xaa" * 33),
                "R5": sigma_coll_long([max_long] * 3),
                "R6": sigma_coll_byte(b"\xbb" * 32),
            },
        ),
        "v13_work_escrow_bill.es": (
            tok1,
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_coll_long([max_long] * 4),
                "R6": sigma_coll_byte(b"\xbb" * 32),
                "R7": sigma_coll_byte(b"\xcc" * 64),
            },
        ),
        "v14_bitcoin_header_relay.es": (
            tok1,
            {
                "R4": sigma_coll_byte(b"\xaa" * 32),
                "R5": sigma_coll_long([max_long] * 3),
                "R6": sigma_coll_long([max_long] * 11),
                "R7": sigma_bigint_32,
                "R8": sigma_avl_relay,
                "R9": sigma_coll_byte(b"\xdd" * 85),
            },
        ),
        "v14_btc_settled_real_bill.es": (
            tok1,
            {
                "R4": sigma_coll_byte(b"\xaa" * 67),
                "R5": sigma_coll_long([max_long] * 5),
                "R6": sigma_coll_byte(b"\xbb" * 66),
                "R7": sigma_coll_byte(b"\xcc" * 64),
                "R8": sigma_coll_byte(b"\xdd" * 32),
                "R9": sigma_coll_byte(b"\xee" * 32),
            },
        ),
        "v14b_relay_tip_bounty.es": (
            [],
            {
                "R4": sigma_coll_byte(b"\xaa" * 98),
                "R5": sigma_coll_long([max_long] * 6),
            },
        ),
        "v15_zk_dark_pool_bill.es": (
            tok1,
            {
                "R4": sigma_coll_byte(pk33),
                "R5": sigma_group_element(pk33),
                "R6": sigma_group_element(pk33),
                "R7": sigma_coll_group_element([pk33] * 4),
                "R8": sigma_coll_byte(b"\xaa" * 32),
                "R9": sigma_coll_byte(b"\xbb" * 96),
            },
        ),
        "v15_zk_solvency_vault.es": (
            tok2,
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_coll_long([max_long] * 4),
                "R6": sigma_group_element(pk33),
                "R7": sigma_coll_byte(b"\xbb" * 32),
            },
        ),
        "v16_dark_pool_clearing_bank.es": (
            tok2,
            {
                "R4": sigma_coll_byte(b"\xaa" * 99),
                "R5": sigma_coll_long([max_long] * 6),
                "R6": sigma_group_element(pk33),
                "R7": sigma_coll_byte(b"\xbb" * 32),
                "R8": sigma_coll_byte(b"\xcc" * 32),
            },
        ),
        "v17_batchable_dark_pool_bill.es": (
            tok1,
            {
                "R4": sigma_coll_byte(pk33),
                "R5": sigma_group_element(pk33),
                "R6": sigma_group_element(pk33),
                "R7": sigma_coll_group_element([pk33] * 4),
                "R8": sigma_coll_byte(b"\xaa" * 32),
                "R9": sigma_coll_byte(b"\xbb" * 96),
            },
        ),
        "v17_btc_spv_batch_dark_bank.es": (
            tok2,
            {
                "R4": sigma_coll_byte(b"\xaa" * 99),
                "R5": sigma_coll_long([max_long] * 7),
                "R6": sigma_group_element(pk33),
                "R7": sigma_coll_byte(b"\xbb" * 96),
                "R8": sigma_coll_byte(b"\xcc" * 32),
            },
        ),
        "v18_zk_cycle_netting.es": (
            tok1,
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_group_element(pk33),
                "R6": sigma_coll_byte(b"\xbb" * 64),
                "R7": sigma_coll_long([max_long] * 4),
                "R8": sigma_coll_byte(b"\xcc" * 64),
            },
        ),
        "v18_constant_shape_zeroleak_v2.es": (
            tok1,
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_group_element(pk33),
                "R6": sigma_coll_byte(b"\xbb" * 64),
                "R7": sigma_coll_long([2_147_481_487, max_long, (1 << 62) - 1]),
                "R8": sigma_coll_byte(b"\xcc" * 64),
                "R9": sigma_coll_group_element([pk33] * 3),
            },
        ),
        "v100_adaptor_lock.es": (
            [{"tokenId": blake2b256(bytes([i])).hex(), "amount": max_long} for i in range(31)],
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_group_element(pk33),
                "R6": "04" + vlq_encode((1 << 64) - 2).hex(),
                "R7": sigma_coll_byte(b"\xbb" * 64),
                "R8": sigma_coll_byte(b"\xcc" * 32),
                "R9": sigma_coll_byte(b"\xdd" * 32),
            },
        ),
        "v19_demo1_backed_redemption.es": (
            tok1,
            {"R4": sigma_coll_byte(b"\xaa" * 33), "R5": sigma_long(max_long)},
        ),
        "v19_demo3_customer_order.es": (
            tok1,
            {"R4": sigma_coll_byte(b"\xaa" * 33), "R5": sigma_long(max_long)},
        ),
        "v19_demo3_house_guarantee.es": (
            tok1,
            {"R4": sigma_coll_byte(b"\xaa" * 66), "R5": sigma_long(max_long)},
        ),
    }
    # V20 uses fixed deposits, one-byte auth quantities and bounded clocks.
    # Use independent maximum widths even when they cannot coexist in a series.
    value = max_long
    if contract_name.startswith("v20_") or contract_name.startswith("pred_"):
        from .v20_microkernel import V20_MAX_FACE_NANOERG, V20_MAX_MATURITY, V20_VAULT_LIMIT

        high = V20_MAX_MATURITY
        limit = V20_VAULT_LIMIT
        two = [*tok1, {"tokenId": "bb" * 32, "amount": 33}]
        point = sigma_group_element(pk33)
        digest = sigma_coll_byte(bytes(32))
        value = 2_000_000
        if contract_name == "v20_microkernel_vault.es":
            value = limit
            profiles[contract_name] = (two, {
                "R4": sigma_coll_group_element([pk33] * 3),
                "R5": sigma_coll_long([limit, high, 31, high - 1, 31, 31]),
                "R6": point, "R7": sigma_coll_byte(bytes(160)), "R8": digest, "R9": digest,
            })
        elif contract_name in ("v20_mod_underwrite_quota.es", "v20_mod_freeze_option.es", "v20_pair_clear.es"):
            profiles[contract_name] = ([], {})
        elif contract_name == "v20_mod_predicate_claim.es":
            profiles[contract_name] = (tok1, {
                "R4": digest,
                "R5": sigma_avl_tree(bytes(33), tree_flags=0x01, key_length=32, value_length_opt=1),
                "R6": sigma_coll_long([high, limit, limit]),
                "R7": point,
            })
        elif contract_name == "v20_credit_tier_verifier.es":
            value = max_long
            # Max positive 5-byte ZigZag SInt in sigmastate (2^30 - 1; >=2^30 sign-extends to 10B in Scala);
            # protocol bounds are maxTier<=3, minCycles<=1e6, slashCnt<=127.
            max_cfg_int = (1 << 30) - 1
            profiles[contract_name] = (tok1, {
                "R4": sigma_avl_tree(bytes(33), tree_flags=0x07, key_length=32, value_length_opt=None),
                "R5": sigma_coll_int([max_cfg_int, max_cfg_int, max_cfg_int]),
                "R6": point,
            })
        elif contract_name == "v20_prorata_liquidation_pool.es":
            value = 10**17 + 32_000_000
            faces = [limit] * 32
            profiles[contract_name] = (two, {
                "R4": point, "R5": sigma_coll_long([high + 7200, 32, sum(faces), limit, 1]),
                "R6": sigma_coll_group_element([pk33] * 32), "R7": sigma_coll_byte(bytes(64)),
                "R8": sigma_coll_long(faces),
            })
        elif contract_name == "v20_dark_bill.es":
            profiles[contract_name] = (tok1, {
                "R4": sigma_long(high), "R5": point, "R6": point, "R7": point,
                "R8": digest, "R9": sigma_coll_byte(bytes(72)),
            })
        elif contract_name.startswith("pred_"):
            pred_r6_lens = {
                "pred_agent_mandate_breach.es": 57,
                "pred_btc_non_delivery.es": 88,
                "pred_unpaid_bill.es": 105,
                "pred_l2_equivocation.es": 73,
                "pred_zktls_attested_breach.es": 106,
                "pred_btc_l2_equivocation.es": 82,
            }
            if contract_name in pred_r6_lens:
                value = limit
                profiles[contract_name] = ([], {
                    "R4": digest,
                    "R5": digest,
                    "R6": sigma_coll_byte(bytes(pred_r6_lens[contract_name])),
                    "R7": sigma_long(limit),
                })
    if contract_name not in profiles:
        raise KeyError(f"missing worst-case ErgoBox ABI profile for covenant {contract_name!r}")
    assets, regs = profiles[contract_name]
    return len(
        serialize_ergo_box(
            value=value,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=max_int,
            assets=assets,
            registers=regs,
            tx_id_hex="ff" * 32,
            index=32767,
        )
    )
