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

from .avl import SCOREX_EMPTY_DIGEST_HEX
from .cbor import RefKind, TypedRef33, blake2b256

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

_validate_pubkey_fn: Any = None


def validate_pubkey(pubkey33: bytes) -> None:
    global _validate_pubkey_fn
    fn = _validate_pubkey_fn
    if fn is None:
        from .schnorr import validate_pubkey as _vp

        fn = _vp
        _validate_pubkey_fn = fn
    fn(pubkey33)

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
    if type(n) is not int or n < 0:
        raise ValueError("vlq_encode requires non-negative non-bool integer")
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def zigzag_encode(n: int) -> int:
    """Signed integer ZigZag transform matching Ergo sigmastate DataSerializer."""
    if type(n) is not int:
        raise ValueError("zigzag_encode requires non-bool integer")
    return (n << 1) if n >= 0 else ((-n << 1) - 1)


_HEX_U8: tuple[str, ...] = tuple(f"{i:02x}" for i in range(256))
_HEX_VLQ_CONT: tuple[str, ...] = tuple(f"{i | 0x80:02x}" for i in range(128))
_SIGMA_BYTE_HEX: tuple[str, ...] = tuple(f"02{i:02x}" for i in range(256))
_SIGMA_INT_SMALL: tuple[str, ...] = tuple(f"04{i:02x}" for i in range(128))
_SIGMA_LONG_SMALL: tuple[str, ...] = tuple(f"05{i:02x}" for i in range(128))


def sigma_byte(val: int) -> str:
    """Serialize Ergo SByte constant (type code 0x02)."""
    if type(val) is int:
        if -128 <= val <= 127:
            return _SIGMA_BYTE_HEX[val & 0xFF]
        raise ValueError(f"SByte out of range: {val}")
    raise TypeError(f"SByte requires non-bool int, got {type(val).__name__}")


def sigma_int(val: int) -> str:
    """Serialize Ergo SInt constant (type code 0x04 + ZigZag VLQ)."""
    if type(val) is int:
        if 0 <= val < 64:
            return _SIGMA_INT_SMALL[val << 1]
        if 0 <= val < 0x80000000:
            zz = val << 1
        elif -64 <= val < 0:
            return _SIGMA_INT_SMALL[(-val << 1) - 1]
        elif -0x80000000 <= val < 0:
            zz = (-val << 1) - 1
        else:
            raise ValueError(f"SInt out of range: {val}")
        hc = _HEX_VLQ_CONT
        hu = _HEX_U8
        if zz < 0x4000:
            return f"04{hc[zz & 0x7F]}{hu[zz >> 7]}"
        if zz < 0x200000:
            return f"04{hc[zz & 0x7F]}{hc[(zz >> 7) & 0x7F]}{hu[zz >> 14]}"
        if zz < 0x10000000:
            return f"04{hc[zz & 0x7F]}{hc[(zz >> 7) & 0x7F]}{hc[(zz >> 14) & 0x7F]}{hu[zz >> 21]}"
        return f"04{hc[zz & 0x7F]}{hc[(zz >> 7) & 0x7F]}{hc[(zz >> 14) & 0x7F]}{hc[(zz >> 21) & 0x7F]}{hu[zz >> 28]}"
    raise TypeError(f"SInt requires non-bool int, got {type(val).__name__}")


def sigma_long(val: int) -> str:
    """Serialize Ergo SLong constant (type code 0x05 + ZigZag VLQ)."""
    if type(val) is int:
        if 0 <= val < 64:
            return _SIGMA_LONG_SMALL[val << 1]
        if 0 <= val < 0x8000000000000000:
            zz = val << 1
        elif -64 <= val < 0:
            return _SIGMA_LONG_SMALL[(-val << 1) - 1]
        elif -0x8000000000000000 <= val < 0:
            zz = (-val << 1) - 1
        else:
            raise ValueError(f"SLong out of range: {val}")
        hc = _HEX_VLQ_CONT
        hu = _HEX_U8
        if zz < 0x4000:
            return f"05{hc[zz & 0x7F]}{hu[zz >> 7]}"
        if zz < 0x200000:
            return f"05{hc[zz & 0x7F]}{hc[(zz >> 7) & 0x7F]}{hu[zz >> 14]}"
        if zz < 0x10000000:
            return f"05{hc[zz & 0x7F]}{hc[(zz >> 7) & 0x7F]}{hc[(zz >> 14) & 0x7F]}{hu[zz >> 21]}"
        if zz < 0x800000000:
            return f"05{hc[zz & 0x7F]}{hc[(zz >> 7) & 0x7F]}{hc[(zz >> 14) & 0x7F]}{hc[(zz >> 21) & 0x7F]}{hu[zz >> 28]}"
        parts = ["05"]
        while zz >= 0x80:
            parts.append(hc[zz & 0x7F])
            zz >>= 7
        parts.append(hu[zz])
        return "".join(parts)
    raise TypeError(f"SLong requires non-bool int, got {type(val).__name__}")


def sigma_big_int(val: int) -> str:
    """Serialize Ergo SBigInt constant (type code 0x06 + VLQ(len) + minimal signed two's-complement BE bytes)."""
    if type(val) is not int:
        raise TypeError(f"SBigInt requires non-bool int, got {type(val).__name__}")
    if not (-(1 << 255) <= val < (1 << 255)):
        raise ValueError(f"SBigInt out of 256-bit signed Ergo consensus range: {val}")
    if val == 0:
        raw = b"\x00"
    else:
        nbytes = (val.bit_length() + 8) // 8
        raw = val.to_bytes(nbytes, "big", signed=True)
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
    if type(data) is not bytes and not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Coll[Byte] requires bytes or bytearray, got {type(data).__name__}")
    return (bytes([0x0E]) + vlq_encode(len(data)) + bytes(data)).hex()


def sigma_coll_int(values: list[int] | tuple[int, ...]) -> str:
    """Serialize Ergo Coll[Int] constant (type code 0x10 + VLQ length + ZigZag VLQ ints)."""
    if not isinstance(values, (list, tuple)):
        raise TypeError("Coll[Int] requires list or tuple")
    out = bytearray([0x10])
    out.extend(vlq_encode(len(values)))
    for v in values:
        if type(v) is not int or not (-(1 << 31) <= v < (1 << 31)):
            raise ValueError(f"Coll[Int] item out of range or non-int: {v!r}")
        out.extend(vlq_encode(zigzag_encode(v)))
    return out.hex()


def sigma_coll_long(values: list[int] | tuple[int, ...]) -> str:
    """Serialize Ergo Coll[Long] constant (type code 0x11 + VLQ length + ZigZag VLQ longs)."""
    if not isinstance(values, (list, tuple)):
        raise TypeError("Coll[Long] requires list or tuple")
    out = bytearray([0x11])
    out.extend(vlq_encode(len(values)))
    for v in values:
        if type(v) is not int or not (-(1 << 63) <= v < (1 << 63)):
            raise ValueError(f"Coll[Long] item out of range or non-int: {v!r}")
        out.extend(vlq_encode(zigzag_encode(v)))
    return out.hex()


def sigma_coll_group_element(pubkeys33: list[bytes] | tuple[bytes, ...]) -> str:
    """Serialize Ergo Coll[GroupElement] constant (type code 0x13 = 0x0c + 0x07 + VLQ length + 33B points)."""
    if not isinstance(pubkeys33, (list, tuple)):
        raise TypeError("Coll[GroupElement] requires list or tuple")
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
    if not isinstance(digest33, (bytes, bytearray)) or len(digest33) != 33:
        raise ValueError("AvlTree digest must be 33 bytes")
    if type(tree_flags) is not int or not (0 <= tree_flags <= 0xFF):
        raise ValueError("AvlTree tree_flags must be uint8")
    if type(key_length) is not int or key_length < 1:
        raise ValueError("AvlTree key_length must be positive integer")
    out = bytearray([0x64])
    out.extend(digest33)
    out.append(tree_flags)
    out.extend(vlq_encode(key_length))
    if value_length_opt is None:
        out.append(0x00)
    else:
        if type(value_length_opt) is not int or value_length_opt < 0:
            raise ValueError("AvlTree value_length_opt must be non-negative non-bool integer")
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
    if (
        not isinstance(channel_box_id, (bytes, bytearray))
        or len(channel_box_id) != 32
        or not isinstance(asset_ref33, (bytes, bytearray))
        or len(asset_ref33) != 33
    ):
        raise ValueError("channel_box_id must be 32B and asset_ref33 must be 33B")
    if type(amount) is not int or not (0 <= amount < (1 << 63)):
        raise ValueError(f"V03C voucher amount must be in [0, 2^63 - 1], got {amount!r}")
    if type(expiry_height) is not int or not (0 <= expiry_height < (1 << 63)):
        raise ValueError(f"V03C voucher expiry_height must be in [0, 2^63 - 1], got {expiry_height!r}")
    validate_pubkey(payer_pubkey33)
    validate_pubkey(payee_pubkey33)
    channel_ref = TypedRef33(RefKind.CHANNEL, bytes(channel_box_id)).to_bytes()
    return blake2b256(
        channel_ref
        + bytes(asset_ref33)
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
        pk_b = bytes(pk)
        if pk_b in seen:
            raise ValueError("duplicate creditor pubkey in V03R roster")
        seen.add(pk_b)
        if type(limit) is not int or limit < 0 or limit >= (1 << 63):
            raise ValueError(f"invalid credit limit {limit!r}")
        out.extend(pk_b)
        out.extend(limit.to_bytes(8, "big"))
    return bytes(out)


def build_v03r_descriptor(
    asset_ref33: bytes,
    tracker_ref33: bytes,
    cohort_id32: bytes,
) -> bytes:
    """Build 99-byte V03R R7 descriptor: 0x03 || AssetRef33(33B) || TrackerRef33(33B) || cohortId32(32B)."""
    if (
        not isinstance(asset_ref33, (bytes, bytearray))
        or len(asset_ref33) != 33
        or not isinstance(tracker_ref33, (bytes, bytearray))
        or len(tracker_ref33) != 33
        or not isinstance(cohort_id32, (bytes, bytearray))
        or len(cohort_id32) != 32
    ):
        raise ValueError("descriptor fields must be 33B, 33B, 32B")
    desc = bytes([int(RefKind.RESERVE)]) + bytes(asset_ref33) + bytes(tracker_ref33) + bytes(cohort_id32)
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
    if (
        not isinstance(reserve_nft_id32, (bytes, bytearray))
        or len(reserve_nft_id32) != 32
        or not isinstance(asset_ref33, (bytes, bytearray))
        or len(asset_ref33) != 33
        or not isinstance(tracker_ref33, (bytes, bytearray))
        or len(tracker_ref33) != 33
        or not isinstance(cohort_id32, (bytes, bytearray))
        or len(cohort_id32) != 32
    ):
        raise ValueError("invalid V03R claim message field lengths")
    if type(total_debt) is not int or not (0 <= total_debt < (1 << 63)):
        raise ValueError(f"V03R total_debt must be in [0, 2^63 - 1], got {total_debt!r}")
    if type(timestamp_ms) is not int or not (0 <= timestamp_ms < (1 << 63)):
        raise ValueError(f"V03R timestamp_ms must be in [0, 2^63 - 1], got {timestamp_ms!r}")
    validate_pubkey(issuer_pubkey33)
    validate_pubkey(creditor_pubkey33)
    reserve_ref = TypedRef33(RefKind.RESERVE, bytes(reserve_nft_id32)).to_bytes()
    return blake2b256(
        reserve_ref
        + bytes(asset_ref33)
        + bytes(tracker_ref33)
        + bytes(cohort_id32)
        + issuer_pubkey33
        + creditor_pubkey33
        + total_debt.to_bytes(8, "big")
        + timestamp_ms.to_bytes(8, "big")
    )


# ---------------------------------------------------------------------------
# Ergo Box & ErgoLikeContext / Unsigned Transaction Builders
# ---------------------------------------------------------------------------

_EXPECTED_REGISTER_KEYS: tuple[str, ...] = ("R4", "R5", "R6", "R7", "R8", "R9")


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
    if type(value) is not int or not (1 <= value < (1 << 63)):
        raise ValueError(f"ErgoBox value must be in [1, 2^63 - 1], got {value!r}")
    if not isinstance(ergo_tree_hex, str):
        raise TypeError("ergo_tree_hex must be str")
    tree_bytes = bytes.fromhex(ergo_tree_hex)
    if not tree_bytes:
        raise ValueError("ergo_tree_hex must not be empty")
    if type(creation_height) is not int or not (0 <= creation_height < (1 << 31)):
        raise ValueError(f"ErgoBox creation_height must be in [0, 2^31 - 1], got {creation_height!r}")
    if type(index) is not int or not (0 <= index <= 32767):
        raise ValueError(f"ErgoBox output index must be in [0, 32767], got {index!r}")
    if not isinstance(tx_id_hex, str):
        raise TypeError("tx_id_hex must be str")
    tx_bytes = bytes.fromhex(tx_id_hex)
    if len(tx_bytes) != 32:
        raise ValueError("transactionId must be 32 bytes")

    out = bytearray()
    out.extend(vlq_encode(value))
    out.extend(tree_bytes)
    out.extend(vlq_encode(creation_height))
    toks = list(assets or [])
    if len(toks) > 255:
        raise ValueError("ErgoBox cannot contain more than 255 distinct tokens")
    out.extend(vlq_encode(len(toks)))
    seen_tids: set[bytes] = set()
    for tok in toks:
        if not isinstance(tok, dict):
            raise TypeError("ErgoBox asset entry must be dict")
        raw_tid = tok.get("tokenId")
        if not isinstance(raw_tid, str) or any(ch.isspace() for ch in raw_tid):
            raise ValueError("tokenId must be clean hex string")
        tid = bytes.fromhex(raw_tid)
        if len(tid) != 32:
            raise ValueError("tokenId must be 32 bytes")
        if tid in seen_tids:
            raise ValueError("duplicate tokenId in ErgoBox assets")
        seen_tids.add(tid)
        t_amt = tok.get("amount")
        if type(t_amt) is not int or not (1 <= t_amt < (1 << 63)):
            raise ValueError(f"ErgoBox token amount must be in [1, 2^63 - 1], got {t_amt!r}")
        out.extend(tid)
        out.extend(vlq_encode(t_amt))

    regs = dict(registers or {})
    n_regs = len(regs)
    if n_regs > 6:
        raise ValueError("ErgoBox supports at most 6 additional registers (R4..R9)")
    expected_keys = _EXPECTED_REGISTER_KEYS[:n_regs]
    for k in expected_keys:
        if k not in regs:
            raise ValueError(
                f"ErgoBox additionalRegisters must be dense contiguous R4..R{3 + n_regs}, got {sorted(regs.keys())!r}"
            )
    out.extend(vlq_encode(n_regs))
    for k in expected_keys:
        reg_hex = regs[k]
        if not isinstance(reg_hex, str):
            raise TypeError(f"register {k} hex value must be str")
        reg_bytes = bytes.fromhex(reg_hex)
        if not reg_bytes:
            raise ValueError(f"register {k} serialized constant must not be empty")
        out.extend(reg_bytes)
    out.extend(tx_bytes)
    out.extend(vlq_encode(index))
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
    if (
        not isinstance(avl_digest33, (bytes, bytearray))
        or len(avl_digest33) != 33
        or not isinstance(unsigned_round_hash32, (bytes, bytearray))
        or len(unsigned_round_hash32) != 32
        or not isinstance(evidence_manifest_hash32, (bytes, bytearray))
        or len(evidence_manifest_hash32) != 32
        or not isinstance(prev_anchor_id32, (bytes, bytearray))
        or len(prev_anchor_id32) != 32
    ):
        raise ValueError("invalid V19 Demo 2 anchor digest sizes")
    if type(creation_height) is not int or not (0 <= creation_height < (1 << 31)):
        raise ValueError(f"creation_height out of Int32 bounds: {creation_height!r}")
    return {
        "value": 1_000_000,
        "ergoTree": p2pk_ergo_tree_hex(anchor_pubkey33),
        "assets": [],
        "creationHeight": creation_height,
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
    if type(q_nanoerg) is not int or q_nanoerg < 1:
        raise ValueError(f"q_nanoerg must be positive non-bool integer, got {q_nanoerg!r}")
    if type(fee_nanoerg) is not int or fee_nanoerg < 1:
        raise ValueError(f"fee_nanoerg must be positive non-bool integer, got {fee_nanoerg!r}")
    if 24 * q_nanoerg + fee_nanoerg >= (1 << 63):
        raise ValueError("V19 Demo 3 total output nanoERG exceeds signed 64-bit Long bounds")
    if type(creation_height) is not int or not (0 <= creation_height < (1 << 31)):
        raise ValueError(f"creation_height out of Int32 bounds: {creation_height!r}")
    if not isinstance(delivery_commitment32, (bytes, bytearray)) or len(delivery_commitment32) != 32:
        raise ValueError("delivery_commitment32 must be 32 bytes")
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
_WORST_CASE_NON_TREE_LEN: dict[str, int] | None = None


def _build_worst_case_non_tree_lens() -> dict[str, int]:
    max_long = (1 << 63) - 1
    max_int = (1 << 31) - 1
    pk33 = bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    pk_ge = sigma_group_element(pk33)
    pk_ge4 = sigma_coll_group_element([pk33] * 4)
    tok1 = [{"tokenId": "aa" * 32, "amount": 1}]
    tok2 = [{"tokenId": "aa" * 32, "amount": 1}, {"tokenId": "bb" * 32, "amount": max_long}]
    sigma_bigint_32 = "06" + vlq_encode(32).hex() + ("7f" + "ff" * 31)
    # AvlTree constant: type 0x64 + 33B digest + 1B flags + 4B keyLen + 1B optValLen(Some(96))
    sigma_avl_relay = "64" + ("aa" * 33) + "07" + vlq_encode(8).hex() + "01" + vlq_encode(96).hex()
    slong_max = sigma_long(max_long)

    profiles: dict[str, tuple[list[dict[str, Any]], dict[str, str]]] = {
        "v03c_prepaid_channel.es": (
            tok1,
            {
                "R4": pk_ge,
                "R5": pk_ge,
                "R6": sigma_coll_byte(b"\xaa" * 32),
                "R7": slong_max,
                "R8": slong_max,
            },
        ),
        "v03r_anti_omission_reserve.es": (
            tok1,
            {
                "R4": pk_ge,
                "R5": pk_ge,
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
                "R5": pk_ge,
                "R6": pk_ge,
                "R7": pk_ge4,
                "R8": sigma_coll_byte(b"\xaa" * 32),
                "R9": sigma_coll_byte(b"\xbb" * 96),
            },
        ),
        "v15_zk_solvency_vault.es": (
            tok2,
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": sigma_coll_long([max_long] * 4),
                "R6": pk_ge,
                "R7": sigma_coll_byte(b"\xbb" * 32),
            },
        ),
        "v16_dark_pool_clearing_bank.es": (
            tok2,
            {
                "R4": sigma_coll_byte(b"\xaa" * 99),
                "R5": sigma_coll_long([max_long] * 6),
                "R6": pk_ge,
                "R7": sigma_coll_byte(b"\xbb" * 32),
                "R8": sigma_coll_byte(b"\xcc" * 32),
            },
        ),
        "v17_batchable_dark_pool_bill.es": (
            tok1,
            {
                "R4": sigma_coll_byte(pk33),
                "R5": pk_ge,
                "R6": pk_ge,
                "R7": pk_ge4,
                "R8": sigma_coll_byte(b"\xaa" * 32),
                "R9": sigma_coll_byte(b"\xbb" * 96),
            },
        ),
        "v17_btc_spv_batch_dark_bank.es": (
            tok2,
            {
                "R4": sigma_coll_byte(b"\xaa" * 99),
                "R5": sigma_coll_long([max_long] * 7),
                "R6": pk_ge,
                "R7": sigma_coll_byte(b"\xbb" * 96),
                "R8": sigma_coll_byte(b"\xcc" * 32),
            },
        ),
        "v18_zk_cycle_netting.es": (
            tok1,
            {
                "R4": sigma_coll_byte(b"\xaa" * 66),
                "R5": pk_ge,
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
            {"R4": sigma_coll_byte(b"\xaa" * 33), "R5": slong_max},
        ),
        "v19_demo3_customer_order.es": (
            tok1,
            {"R4": sigma_coll_byte(b"\xaa" * 33), "R5": slong_max},
        ),
        "v19_demo3_house_guarantee.es": (
            tok1,
            {"R4": sigma_coll_byte(b"\xaa" * 66), "R5": slong_max},
        ),
    }
    profile_specs: dict[str, tuple[int, list[dict[str, Any]], dict[str, str]]] = {
        name: (max_long, assets, regs) for name, (assets, regs) in profiles.items()
    }
    # V20 uses fixed deposits, one-byte auth quantities and bounded clocks.
    # Use independent maximum widths even when they cannot coexist in a series.
    from .v20_microkernel import V20_MAX_MATURITY, V20_VAULT_LIMIT

    high = V20_MAX_MATURITY
    limit = V20_VAULT_LIMIT
    two = [*tok1, {"tokenId": "bb" * 32, "amount": 33}]
    point = pk_ge
    digest = sigma_coll_byte(bytes(32))
    # Max positive 5-byte ZigZag SInt in sigmastate (2^30 - 1; >=2^30 sign-extends to 10B in Scala);
    # protocol bounds are maxTier<=3, minCycles<=1e6, slashCnt<=127.
    max_cfg_int = (1 << 30) - 1
    faces = [limit] * 32

    profile_specs["v20_microkernel_vault.es"] = (
        limit,
        two,
        {
            "R4": sigma_coll_group_element([pk33] * 3),
            "R5": sigma_coll_long([limit, high, 31, high - 1, 31, 31]),
            "R6": point,
            "R7": sigma_coll_byte(bytes(160)),
            "R8": digest,
            "R9": digest,
        },
    )
    for mod_name in ("v20_mod_underwrite_quota.es", "v20_mod_freeze_option.es", "v20_pair_clear.es"):
        profile_specs[mod_name] = (2_000_000, [], {})
    profile_specs["v20_mod_predicate_claim.es"] = (
        2_000_000,
        tok1,
        {
            "R4": digest,
            "R5": sigma_avl_tree(bytes(33), tree_flags=0x01, key_length=32, value_length_opt=1),
            "R6": sigma_coll_long([high, limit, limit]),
            "R7": point,
        },
    )
    profile_specs["v20_credit_tier_verifier.es"] = (
        max_long,
        tok1,
        {
            "R4": sigma_avl_tree(bytes(33), tree_flags=0x07, key_length=32, value_length_opt=None),
            "R5": sigma_coll_int([max_cfg_int, max_cfg_int, max_cfg_int]),
            "R6": point,
        },
    )
    profile_specs["v20_prorata_liquidation_pool.es"] = (
        10**17 + 32_000_000,
        two,
        {
            "R4": point,
            "R5": sigma_coll_long([high + 7200, 32, sum(faces), limit, 1]),
            "R6": sigma_coll_group_element([pk33] * 32),
            "R7": sigma_coll_byte(bytes(64)),
            "R8": sigma_coll_long(faces),
        },
    )
    profile_specs["v20_dark_bill.es"] = (
        2_000_000,
        tok1,
        {
            "R4": sigma_long(high),
            "R5": point,
            "R6": point,
            "R7": point,
            "R8": digest,
            "R9": sigma_coll_byte(bytes(72)),
        },
    )
    pred_r6_lens = {
        "pred_agent_mandate_breach.es": 57,
        "pred_btc_non_delivery.es": 88,
        "pred_unpaid_bill.es": 105,
        "pred_l2_equivocation.es": 73,
        "pred_zktls_attested_breach.es": 106,
        "pred_btc_l2_equivocation.es": 82,
    }
    for pred_name, r6_len in pred_r6_lens.items():
        profile_specs[pred_name] = (
            limit,
            [],
            {
                "R4": digest,
                "R5": digest,
                "R6": sigma_coll_byte(bytes(r6_len)),
                "R7": sigma_long(limit),
            },
        )

    ref_tree_len = len(bytes.fromhex(ERGO_MINER_FEE_TREE_HEX))
    return {
        name: len(
            serialize_ergo_box(
                value=value,
                ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
                creation_height=max_int,
                assets=assets,
                registers=regs,
                tx_id_hex="ff" * 32,
                index=32767,
            )
        )
        - ref_tree_len
        for name, (value, assets, regs) in profile_specs.items()
    }


def worst_case_covenant_box_bytes(contract_name: str, ergo_tree_hex: str) -> int:
    """Compute exact worst-case serialized ErgoBox.bytes length for the bundled Valun covenants.

    Uses consensus-maximum VLQ encodings (`Long.MaxValue` value/token amounts/R5 longs,
    `Int.MaxValue` creationHeight, `index = 32767`, maximum register byte sizes per covenant ABI)
    so passing `<= 4096` guarantees the covenant can NEVER hit Ergo's `MaxBoxSize` consensus wall.
    """
    if not isinstance(ergo_tree_hex, str):
        raise TypeError("ergo_tree_hex must be str")
    tree_bytes = bytes.fromhex(ergo_tree_hex)
    if not tree_bytes:
        raise ValueError("ergo_tree_hex must not be empty")
    global _WORST_CASE_NON_TREE_LEN
    table = _WORST_CASE_NON_TREE_LEN
    if table is None:
        table = _build_worst_case_non_tree_lens()
        _WORST_CASE_NON_TREE_LEN = table
    if contract_name not in table:
        raise KeyError(f"missing worst-case ErgoBox ABI profile for covenant {contract_name!r}")
    return table[contract_name] + len(tree_bytes)
