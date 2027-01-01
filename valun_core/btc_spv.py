"""Zero-Dependency Pure-Python Bitcoin Mainnet SPV Verifier & Ergo Scorex BatchAVLProver (0x07).

Implements bit-exact consensus primitives bridging real Bitcoin Mainnet Proof-of-Work onto
Ergo Sigma v6 (`treeVersion = 3`) covenants (`BitcoinHeaderRelay` MIT a-shannon/ergo-bitcoin-spv,
`v14_btc_settled_real_bill.es`, and `v17_btc_spv_batch_dark_bank.es` Action 5):
  1. `ScorexBatchAVLProver` — bit-exact pure-Python port of `scorex.crypto.authds.avltree.batch.BatchAVLProver`
     supporting `insert`, `update`, `lookup`, 33-byte root `digest()`, and consensus `generate_proof()`.
  2. Bitcoin Proof-of-Work & Wire Codec — 80B header parsing, compact `nBits` target & 256-bit
     chainwork (`floor(2^256 / (target + 1))`), SegWit witness stripping (`txid == dbl_sha256(stripped)[::-1]`),
     canonical stripped-tx output parsing, Merkle branch verification, and CVE-2017-12842 paired coinbase checks.
  3. Live Bitcoin Mainnet Fetcher (`fetch_btc_spv_bundle`) — fetches real Bitcoin Mainnet headers,
     11-block MTP window, epoch start timestamp, transaction, coinbase, and Merkle branches from
     `mempool.space` (with `blockstream.info` fallback), verifies every invariant locally, and builds
     ready-to-submit `BitcoinHeaderRelay` + `V14 Path 1` context extensions!
"""

from __future__ import annotations

import hashlib
import json
import struct
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .cbor import blake2b256
from .ergo_tx import sigma_avl_tree, sigma_big_int, sigma_byte, sigma_coll_byte, sigma_coll_long

BTC_MAINNET_POW_LIMIT = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
TWO_TO_254 = 1 << 254

_LEAF_PACK = 2
_LABEL_PACK = 3
_END_PACK = 4


class BtcSpvError(ValueError):
    """Raised on invalid Bitcoin SPV proofs, headers, or AVL operations."""

    def __init__(self, message: str, error_code: str = "E_BTC_SPV") -> None:
        super().__init__(message)
        self.error_code = error_code


# ---------------------------------------------------------------------------
# 1. Bit-Exact Pure-Python Ergo Scorex BatchAVLProver (0x07)
# ---------------------------------------------------------------------------


@dataclass
class _AvlLeaf:
    key: bytes
    value: bytes
    next_key: bytes
    visited: bool = False
    is_new: bool = True
    label: bytes | None = None


@dataclass
class _AvlInternal:
    key: bytes
    left: _AvlLeaf | _AvlInternal
    right: _AvlLeaf | _AvlInternal
    balance: int
    visited: bool = False
    is_new: bool = True
    label: bytes | None = None


def _update_leaf(node: _AvlLeaf, key: bytes, value: bytes, next_key: bytes) -> _AvlLeaf:
    if node.is_new:
        node.key = key
        node.value = value
        node.next_key = next_key
        node.label = None
        return node
    return _AvlLeaf(key=key, value=value, next_key=next_key)


def _update_internal(
    node: _AvlInternal,
    left: _AvlLeaf | _AvlInternal,
    right: _AvlLeaf | _AvlInternal,
    balance: int,
) -> _AvlInternal:
    if node.is_new:
        node.left = left
        node.right = right
        node.balance = balance
        node.label = None
        return node
    return _AvlInternal(key=node.key, left=left, right=right, balance=balance)


def _reset_tree(node: _AvlLeaf | _AvlInternal | None) -> None:
    if node is None:
        return
    was_new = node.is_new
    node.is_new = False
    node.visited = False
    if was_new and isinstance(node, _AvlInternal):
        _reset_tree(node.left)
        _reset_tree(node.right)


class ScorexBatchAVLProver:
    """Bit-exact pure-Python port of `scorex.crypto.authds.avltree.batch.BatchAVLProver`."""

    def __init__(self, key_length: int = 8, value_length_opt: int | None = 96) -> None:
        self.key_length = int(key_length)
        self.value_length_opt = None if value_length_opt is None else int(value_length_opt)
        self.neg_inf = b"\x00" * self.key_length
        self.pos_inf = b"\xff" * self.key_length
        self.height = 0
        init_val = b"" if self.value_length_opt is None else (b"\x00" * self.value_length_opt)
        self.root: _AvlLeaf | _AvlInternal = _AvlLeaf(
            key=self.neg_inf, value=init_val, next_key=self.pos_inf, visited=False, is_new=False
        )
        self.old_top_node: _AvlLeaf | _AvlInternal = self.root
        self._directions: bytearray = bytearray()
        self._directions_bit_len = 0
        self._found = False

    def compute_label(self, node: _AvlLeaf | _AvlInternal) -> bytes:
        if node.label is not None:
            return node.label
        if isinstance(node, _AvlLeaf):
            node.label = blake2b256(b"\x00" + node.key + node.value + node.next_key)
            return node.label
        left_lbl = self.compute_label(node.left)
        right_lbl = self.compute_label(node.right)
        node.label = blake2b256(bytes([1, node.balance & 0xFF]) + left_lbl + right_lbl)
        return node.label

    def digest(self) -> bytes:
        return self.compute_label(self.root) + bytes([self.height & 0xFF])

    def digest_hex(self) -> str:
        return self.digest().hex()

    def _push_dir(self, is_left: bool) -> None:
        if (self._directions_bit_len & 7) == 0:
            self._directions.append(1 if is_left else 0)
        elif is_left:
            self._directions[self._directions_bit_len >> 3] |= 1 << (self._directions_bit_len & 7)
        self._directions_bit_len += 1

    def _next_dir_is_left(self, key: bytes, internal: _AvlInternal) -> bool:
        if self._found:
            ret = True
        elif key == internal.key:
            self._found = True
            ret = False
        elif key < internal.key:
            ret = True
        else:
            ret = False
        self._push_dir(ret)
        return ret

    def _double_left_rotate(
        self, cur_root: _AvlInternal, left_child: _AvlLeaf | _AvlInternal, right_child: _AvlInternal
    ) -> _AvlInternal:
        new_root = right_child.left
        assert isinstance(new_root, _AvlInternal)
        b = new_root.balance
        new_left_bal = -1 if b == 1 else 0
        new_right_bal = 1 if b == -1 else 0
        new_left = _update_internal(cur_root, left_child, new_root.left, new_left_bal)
        new_right = _update_internal(right_child, new_root.right, right_child.right, new_right_bal)
        return _update_internal(new_root, new_left, new_right, 0)

    def _double_right_rotate(
        self, cur_root: _AvlInternal, left_child: _AvlInternal, right_child: _AvlLeaf | _AvlInternal
    ) -> _AvlInternal:
        new_root = left_child.right
        assert isinstance(new_root, _AvlInternal)
        b = new_root.balance
        new_left_bal = -1 if b == 1 else 0
        new_right_bal = 1 if b == -1 else 0
        new_right = _update_internal(cur_root, new_root.right, right_child, new_right_bal)
        new_left = _update_internal(left_child, left_child.left, new_root.left, new_left_bal)
        return _update_internal(new_root, new_left, new_right, 0)

    def _add_node(self, leaf: _AvlLeaf, key: bytes, value: bytes) -> _AvlInternal:
        next_k = leaf.next_key
        left_leaf = _update_leaf(leaf, leaf.key, leaf.value, key)
        right_leaf = _AvlLeaf(key=key, value=value, next_key=next_k)
        return _AvlInternal(key=key, left=left_leaf, right=right_leaf, balance=0)

    def _modify_helper(
        self, r_node: _AvlLeaf | _AvlInternal, key: bytes, op_type: str, value: bytes | None
    ) -> tuple[_AvlLeaf | _AvlInternal, bool, bool, bytes | None]:
        if isinstance(r_node, _AvlLeaf):
            matched = self._found
            self._found = False
            if matched:
                if op_type == "lookup":
                    r_node.visited = True
                    return r_node, False, False, r_node.value
                if op_type == "insert":
                    raise BtcSpvError("key already exists in Scorex AVL+ tree", error_code="E_AVL_DUP")
                if op_type == "update":
                    assert value is not None
                    if self.value_length_opt is not None and len(value) != self.value_length_opt:
                        raise BtcSpvError("AVL value length mismatch", error_code="E_AVL_VLEN")
                    old_val = r_node.value
                    r_new = _update_leaf(r_node, r_node.key, value, r_node.next_key)
                    r_node.visited = True
                    return r_new, True, False, old_val
                raise BtcSpvError(f"unsupported AVL op: {op_type}", error_code="E_AVL_OP")
            else:
                if op_type == "lookup":
                    r_node.visited = True
                    return r_node, False, False, None
                if op_type == "update":
                    raise BtcSpvError("key not found for AVL update", error_code="E_AVL_NOT_FOUND")
                if op_type == "insert":
                    assert value is not None
                    if self.value_length_opt is not None and len(value) != self.value_length_opt:
                        raise BtcSpvError("AVL value length mismatch", error_code="E_AVL_VLEN")
                    r_node.visited = True
                    return self._add_node(r_node, key, value), True, True, None
                raise BtcSpvError(f"unsupported AVL op: {op_type}", error_code="E_AVL_OP")
        else:
            if self._next_dir_is_left(key, r_node):
                new_child, changed, height_inc, old_val = self._modify_helper(r_node.left, key, op_type, value)
                r_node.visited = True
                if changed:
                    if height_inc and r_node.balance < 0:
                        assert isinstance(new_child, _AvlInternal)
                        if new_child.balance < 0:
                            new_r = _update_internal(r_node, new_child.right, r_node.right, 0)
                            return _update_internal(new_child, new_child.left, new_r, 0), True, False, old_val
                        return self._double_right_rotate(r_node, new_child, r_node.right), True, False, old_val
                    my_height_inc = height_inc and r_node.balance == 0
                    next_bal = r_node.balance - 1 if height_inc else r_node.balance
                    return _update_internal(r_node, new_child, r_node.right, next_bal), True, my_height_inc, old_val
                return r_node, False, False, old_val
            else:
                new_child, changed, height_inc, old_val = self._modify_helper(r_node.right, key, op_type, value)
                r_node.visited = True
                if changed:
                    if height_inc and r_node.balance > 0:
                        assert isinstance(new_child, _AvlInternal)
                        if new_child.balance > 0:
                            new_r = _update_internal(r_node, r_node.left, new_child.left, 0)
                            return _update_internal(new_child, new_r, new_child.right, 0), True, False, old_val
                        return self._double_left_rotate(r_node, r_node.left, new_child), True, False, old_val
                    my_height_inc = height_inc and r_node.balance == 0
                    next_bal = r_node.balance + 1 if height_inc else r_node.balance
                    return _update_internal(r_node, r_node.left, new_child, next_bal), True, my_height_inc, old_val
                return r_node, False, False, old_val

    def _perform(self, key: bytes, op_type: str, value: bytes | None = None) -> bytes | None:
        if len(key) != self.key_length:
            raise BtcSpvError("AVL key length mismatch", error_code="E_AVL_KLEN")
        if key <= self.neg_inf or key >= self.pos_inf:
            raise BtcSpvError("AVL key out of (-inf, +inf) bounds", error_code="E_AVL_BOUNDS")
        saved_bit_len = self._directions_bit_len
        self._found = False
        try:
            new_root, _, height_inc, old_val = self._modify_helper(self.root, key, op_type, value)
            if height_inc:
                self.height += 1
            self.root = new_root
            return old_val
        except Exception:
            old_byte_len = (saved_bit_len + 7) >> 3
            del self._directions[old_byte_len:]
            self._directions_bit_len = saved_bit_len
            if (saved_bit_len & 7) > 0 and self._directions:
                self._directions[-1] &= (1 << (saved_bit_len & 7)) - 1
            self._found = False
            raise

    def insert(self, key: bytes, value: bytes) -> None:
        self._perform(key, "insert", value)

    def update(self, key: bytes, value: bytes) -> bytes | None:
        return self._perform(key, "update", value)

    def lookup(self, key: bytes) -> bytes | None:
        return self._perform(key, "lookup")

    def _pack_tree(self, node: _AvlLeaf | _AvlInternal, chunks: list[bytes], state: dict[str, bool]) -> None:
        if not node.visited:
            chunks.append(bytes([_LABEL_PACK]))
            chunks.append(self.compute_label(node))
            state["prev_leaf_avail"] = False
            return
        node.visited = False
        if isinstance(node, _AvlLeaf):
            chunks.append(bytes([_LEAF_PACK]))
            if not state["prev_leaf_avail"]:
                chunks.append(node.key)
            chunks.append(node.next_key)
            if self.value_length_opt is None:
                chunks.append(struct.pack(">I", len(node.value)))
            chunks.append(node.value)
            state["prev_leaf_avail"] = True
        else:
            self._pack_tree(node.left, chunks, state)
            self._pack_tree(node.right, chunks, state)
            chunks.append(bytes([node.balance & 0xFF]))

    def generate_proof(self) -> bytes:
        chunks: list[bytes] = []
        self._pack_tree(self.old_top_node, chunks, {"prev_leaf_avail": False})
        chunks.append(bytes([_END_PACK]))
        chunks.append(bytes(self._directions))
        _reset_tree(self.root)
        self._directions = bytearray()
        self._directions_bit_len = 0
        self.old_top_node = self.root
        return b"".join(chunks)


# ---------------------------------------------------------------------------
# 2. Bitcoin Proof-of-Work, Wire Stripping & Merkle/Coinbase Verification
# ---------------------------------------------------------------------------


def dbl_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def nbits_to_target(nbits: int) -> int:
    exp = (nbits >> 24) & 0xFF
    mant = nbits & 0x007FFFFF
    if (nbits & 0x00800000) != 0 or mant == 0 or exp < 3 or exp > 32:
        raise BtcSpvError(f"invalid compact nBits: 0x{nbits:08x}", error_code="E_BAD_NBITS")
    return mant << (8 * (exp - 3))


def header_work(nbits: int) -> int:
    """Exact Bitcoin Core & Ergo BitcoinHeaderRelay chainwork formula: floor(2^256 / (target + 1))."""
    target = nbits_to_target(nbits)
    denom = target + 1
    q, r = divmod(TWO_TO_254, denom)
    return q * 4 + (r * 4) // denom


def parse_btc_header(raw80: bytes) -> dict[str, Any]:
    if len(raw80) != 80:
        raise BtcSpvError(f"Bitcoin header must be 80 bytes, got {len(raw80)}", error_code="E_BAD_HEADER_LEN")
    version, prev_internal, merkle_internal, n_time, n_bits, nonce = struct.unpack("<I32s32sIII", raw80)
    hash_internal = dbl_sha256(raw80)
    hash_be = hash_internal[::-1]
    hash_int = int.from_bytes(hash_be, "big")
    target = nbits_to_target(n_bits)
    pow_ok = 0 < target <= BTC_MAINNET_POW_LIMIT and hash_int <= target
    return {
        "version": version,
        "prev_hash_internal": prev_internal,
        "merkle_root_internal": merkle_internal,
        "n_time": n_time,
        "n_bits": n_bits,
        "nonce": nonce,
        "hash_internal": hash_internal,
        "block_hash": hash_be.hex(),
        "target": target,
        "work": header_work(n_bits),
        "pow_ok": pow_ok,
    }


def _read_varint(buf: bytes, off: int) -> tuple[int, int]:
    if off >= len(buf):
        raise BtcSpvError("truncated Bitcoin CompactSize varint", error_code="E_BAD_BTC_TX")
    tag = buf[off]
    if tag < 253:
        return tag, off + 1
    if tag == 253:
        if off + 3 > len(buf):
            raise BtcSpvError("truncated CompactSize u16", error_code="E_BAD_BTC_TX")
        val = int.from_bytes(buf[off + 1 : off + 3], "little")
        if val < 253:
            raise BtcSpvError("non-minimal CompactSize u16", error_code="E_BAD_BTC_TX")
        return val, off + 3
    if tag == 254:
        if off + 5 > len(buf):
            raise BtcSpvError("truncated CompactSize u32", error_code="E_BAD_BTC_TX")
        val = int.from_bytes(buf[off + 1 : off + 5], "little")
        if val < 0x10000:
            raise BtcSpvError("non-minimal CompactSize u32", error_code="E_BAD_BTC_TX")
        return val, off + 5
    if off + 9 > len(buf):
        raise BtcSpvError("truncated CompactSize u64", error_code="E_BAD_BTC_TX")
    val = int.from_bytes(buf[off + 1 : off + 9], "little")
    if val < 0x100000000:
        raise BtcSpvError("non-minimal CompactSize u64", error_code="E_BAD_BTC_TX")
    return val, off + 9


def _encode_varint(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def strip_segwit_tx(raw_tx: bytes) -> bytes:
    """Convert raw Bitcoin transaction (legacy or BIP-144 SegWit) into exact non-witness stripped form."""
    if len(raw_tx) < 10:
        raise BtcSpvError("Bitcoin tx too short", error_code="E_BAD_BTC_TX")
    version = raw_tx[:4]
    off = 4
    is_segwit = len(raw_tx) >= 6 and raw_tx[4] == 0x00 and raw_tx[5] == 0x01
    if is_segwit:
        off = 6
    in_cnt, off = _read_varint(raw_tx, off)
    out_buf = bytearray(version)
    out_buf.extend(_encode_varint(in_cnt))
    for _ in range(in_cnt):
        if off + 36 > len(raw_tx):
            raise BtcSpvError("truncated tx input outpoint", error_code="E_BAD_BTC_TX")
        out_buf.extend(raw_tx[off : off + 36])
        off += 36
        sig_len, off = _read_varint(raw_tx, off)
        if off + sig_len + 4 > len(raw_tx):
            raise BtcSpvError("truncated tx input scriptSig/sequence", error_code="E_BAD_BTC_TX")
        out_buf.extend(_encode_varint(sig_len))
        out_buf.extend(raw_tx[off : off + sig_len + 4])
        off += sig_len + 4
    out_cnt, off = _read_varint(raw_tx, off)
    out_buf.extend(_encode_varint(out_cnt))
    for _ in range(out_cnt):
        if off + 8 > len(raw_tx):
            raise BtcSpvError("truncated tx output value", error_code="E_BAD_BTC_TX")
        out_buf.extend(raw_tx[off : off + 8])
        off += 8
        spk_len, off = _read_varint(raw_tx, off)
        if off + spk_len > len(raw_tx):
            raise BtcSpvError("truncated tx output scriptPubKey", error_code="E_BAD_BTC_TX")
        out_buf.extend(_encode_varint(spk_len))
        out_buf.extend(raw_tx[off : off + spk_len])
        off += spk_len
    if is_segwit:
        for _ in range(in_cnt):
            wit_items, off = _read_varint(raw_tx, off)
            for _ in range(wit_items):
                item_len, off = _read_varint(raw_tx, off)
                off += item_len
    if off + 4 != len(raw_tx):
        raise BtcSpvError(f"trailing bytes in Bitcoin tx ({off + 4} != {len(raw_tx)})", error_code="E_BAD_BTC_TX")
    out_buf.extend(raw_tx[off : off + 4])
    return bytes(out_buf)


def parse_stripped_tx_outputs(stripped_tx: bytes) -> list[dict[str, Any]]:
    """Parse outputs of a stripped non-witness Bitcoin TX matching V14 ErgoScript parser."""
    off = 4
    in_cnt, off = _read_varint(stripped_tx, off)
    for _ in range(in_cnt):
        off += 36
        sig_len, off = _read_varint(stripped_tx, off)
        off += sig_len + 4
    out_cnt, off = _read_varint(stripped_tx, off)
    outs: list[dict[str, Any]] = []
    for vout in range(out_cnt):
        sats = int.from_bytes(stripped_tx[off : off + 8], "little")
        off += 8
        spk_len, off = _read_varint(stripped_tx, off)
        spk = stripped_tx[off : off + spk_len]
        off += spk_len
        outs.append({"vout": vout, "value_sats": sats, "scriptpubkey_hex": spk.hex()})
    if off + 4 != len(stripped_tx):
        raise BtcSpvError("stripped tx trailing bytes mismatch", error_code="E_BAD_BTC_TX")
    return outs


def verify_cve_2017_12842_coinbase(cb_stripped: bytes) -> bool:
    """5-predicate CVE-2017-12842 coinbase structural guard matching `v14_btc_settled_real_bill.es`."""
    return (
        len(cb_stripped) >= 42
        and len(cb_stripped) != 64
        and cb_stripped[4] == 1
        and cb_stripped[5:37] == (b"\x00" * 32)
        and cb_stripped[37:41] == (b"\xff" * 4)
    )


def compute_merkle_root(leaf_internal32: bytes, index: int, branch_display_hex: list[str]) -> bytes:
    """Compute Bitcoin block Merkle root (internal byte order) from display-order sibling hexes."""
    cur = leaf_internal32
    idx = int(index)
    for sib_hex in branch_display_hex:
        sib_raw = bytes.fromhex(sib_hex)
        if len(sib_raw) != 32:
            raise BtcSpvError("Merkle branch sibling must be exactly 32 bytes (64 hex chars)", error_code="E_BAD_MERKLE")
        sib = sib_raw[::-1]
        if idx & 1:
            cur = dbl_sha256(sib + cur)
        else:
            cur = dbl_sha256(cur + sib)
        idx >>= 1
    if idx != 0:
        raise BtcSpvError("Merkle branch depth too short for tx index", error_code="E_BAD_MERKLE")
    return cur


MAX_SIGNED_BIGINT_255 = (1 << 255) - 1
V14_WORK_PER_SUCCESSOR = 1 << 78


def v14_finality_ok(
    *, block_height: int, tip_height: int, min_confs: int, block_work: int, tip_work: int
) -> bool:
    """Mirror V14 Path 1 on authenticated values. Work includes the payment block at both ends."""
    if any(type(v) is not int for v in (block_height, tip_height, min_confs, block_work, tip_work)):
        return False
    if not (0 <= block_height <= tip_height < 1 << 63 and 1 <= min_confs <= tip_height - block_height + 1):
        return False
    if not (0 < block_work <= tip_work <= MAX_SIGNED_BIGINT_255):
        return False
    if tip_height == block_height:
        return tip_work == block_work
    return tip_work > block_work and tip_work - block_work >= (min_confs - 1) * V14_WORK_PER_SUCCESSOR


def relay_avl_entry(
    btc_height: int,
    hdr_info: dict[str, Any],
    cum_work: int,
    *,
    epoch_start_time: int | None = None,
) -> tuple[bytes, bytes]:
    """Build exact `BitcoinHeaderRelay` AVL+ `(key8, val96|val108)` entry.

    - Default (`epoch_start_time is None`, 96B / `0x60`):
      `be64(height + 1) -> hashInternal(32B) || merkleRootInternal(32B) || cumWorkBE(32B)`.
    - Authenticated 108B (`epoch_start_time is not None`, `0x6C`, matching `v14_bitcoin_header_relay.es`):
      `... || be32(nTime) || be32(nBits) || be32(epochStart)`.
    """
    cw = int(cum_work)
    if not (0 < cw <= MAX_SIGNED_BIGINT_255):
        raise BtcSpvError("cumulative chainwork outside signed Ergo BigInt range (0, 2^255-1]", error_code="E_WORK_OVERFLOW")
    key8 = struct.pack(">Q", int(btc_height) + 1)
    work32 = cw.to_bytes(32, "big")
    val96 = hdr_info["hash_internal"] + hdr_info["merkle_root_internal"] + work32
    if epoch_start_time is None:
        return key8, val96
    n_time = int(hdr_info["n_time"])
    n_bits = int(hdr_info["n_bits"])
    ep_start = int(epoch_start_time)
    for field_name, field_val in (("n_time", n_time), ("n_bits", n_bits), ("epoch_start_time", ep_start)):
        if not (0 <= field_val <= 0xFFFFFFFF):
            raise BtcSpvError(f"relay AVL 108B {field_name} outside uint32 range", error_code="E_BAD_HEADER")
    return key8, val96 + struct.pack(">III", n_time, n_bits, ep_start)


def relay_avl_entry_108(
    btc_height: int,
    hdr_info: dict[str, Any],
    cum_work: int,
    epoch_start_time: int,
) -> tuple[bytes, bytes]:
    """Build exact 108-byte (`0x6C`) `v14_bitcoin_header_relay.es` AVL+ `(key8, val108)` entry."""
    return relay_avl_entry(btc_height, hdr_info, cum_work, epoch_start_time=epoch_start_time)


def pack_v14_spv_extension(
    *,
    stripped_tx: bytes,
    tx_merkle_branch_display: list[str],
    coinbase_stripped: bytes,
    coinbase_merkle_branch_display: list[str],
    btc_height: int,
    tx_index: int,
    target_vout: int,
    avl_lookup_proof: bytes,
) -> dict[str, str]:
    """Encode exact Ergo context extension vars `#0..#4` for `v14_btc_settled_real_bill.es` Path 1."""
    tx_sibs = b"".join(bytes.fromhex(h)[::-1] for h in tx_merkle_branch_display)
    cb_sibs = b"".join(bytes.fromhex(h)[::-1] for h in coinbase_merkle_branch_display)
    cb_packed = struct.pack(">H", len(coinbase_stripped)) + coinbase_stripped + cb_sibs
    meta_and_avl = struct.pack(">QQQ", int(btc_height), int(tx_index), int(target_vout)) + avl_lookup_proof
    return {
        "0": sigma_coll_byte(stripped_tx),
        "1": sigma_coll_byte(tx_sibs),
        "2": sigma_coll_byte(cb_packed),
        "3": sigma_coll_byte(meta_and_avl),
        "4": sigma_byte(1),
    }


def make_relay_registers(
    *,
    tip_hash_internal: bytes,
    tip_height: int,
    current_nbits: int,
    epoch_start_time: int,
    recent_times: list[int],
    cum_work: int,
    avl_digest33: bytes,
    value_length_opt: int = 96,
) -> dict[str, str]:
    """Build exact `BitcoinHeaderRelay` Ergo registers `R4..R8` (`AvlTree 0x07`, keyLen=8, valLen=96|108)."""
    if type(value_length_opt) is not int or value_length_opt not in (96, 108):
        raise BtcSpvError("relay R8 value_length_opt must be 96 (0x60) or 108 (0x6C)", error_code="E_BAD_RELAY_R8")
    return {
        "R4": sigma_coll_byte(tip_hash_internal),
        "R5": sigma_coll_long([int(tip_height), int(current_nbits), int(epoch_start_time)]),
        "R6": sigma_coll_long([int(t) for t in recent_times]),
        "R7": sigma_big_int(int(cum_work)),
        "R8": sigma_avl_tree(avl_digest33, tree_flags=0x07, key_length=8, value_length_opt=value_length_opt),
    }


# ---------------------------------------------------------------------------
# 3. Live Bitcoin Mainnet SPV Fetcher & End-to-End Offline Verifier
# ---------------------------------------------------------------------------


def _http_get_text(path: str, *, bases: tuple[str, ...] = ("https://mempool.space/api", "https://blockstream.info/api")) -> str:
    last_err: Exception | None = None
    for base in bases:
        url = f"{base.rstrip('/')}/{path.lstrip('/')}"
        req = urllib.request.Request(url, headers={"User-Agent": "valun-core-spv/0.9.0", "Accept": "*/*"})
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                return resp.read().decode("utf-8").strip()
        except Exception as exc:
            last_err = exc
    raise BtcSpvError(f"failed fetching Bitcoin API {path}: {last_err}", error_code="E_BTC_API")


def _http_get_json(path: str) -> Any:
    return json.loads(_http_get_text(path))


def fetch_btc_spv_bundle(
    txid: str,
    *,
    target_vout: int = 0,
    confs: int = 3,
    init_cum_work: int = 1 << 80,
) -> dict[str, Any]:
    """Fetch & cryptographically verify a complete real Bitcoin Mainnet SPV + Ergo BatchAVLProver bundle!

    Fetches:
      - Anchor block `btc_height - 1` + its 11-block MTP timestamp window + epoch-start block timestamp
      - Confirming blocks `btc_height .. btc_height + confs - 1` (80-byte raw PoW headers!)
      - Target transaction raw hex -> witness-stripped TX + Merkle proof (`tx_index >= 1`)
      - Paired coinbase transaction raw hex -> witness-stripped coinbase + Merkle proof (CVE-2017-12842)
      - Exact Ergo `ScorexBatchAVLProver (0x07)` genesis digest, batch-insert proof, post-append digest,
        and V14 lookup proof!
    """
    tid = str(txid).strip().lower()
    if len(tid) != 64:
        raise BtcSpvError("Bitcoin txid must be 64 hex chars", error_code="E_BAD_TXID")
    if not (1 <= confs <= 6):
        raise BtcSpvError("confs must be in 1..6 (BitcoinHeaderRelay batch size)", error_code="E_BAD_CONFS")

    tx_json = _http_get_json(f"tx/{tid}")
    status = tx_json.get("status") or {}
    if not status.get("confirmed"):
        raise BtcSpvError(f"Bitcoin tx {tid} is not yet confirmed on-chain", error_code="E_BTC_UNCONFIRMED")
    btc_height = int(status["block_height"])
    block_hash = str(status["block_hash"])

    mp = _http_get_json(f"tx/{tid}/merkle-proof")
    tx_index = int(mp["pos"])
    tx_branch = [str(h).lower() for h in mp["merkle"]]
    if tx_index < 1:
        raise BtcSpvError("cannot use coinbase transaction (tx_index == 0) as SPV payment", error_code="E_COINBASE_TX")

    raw_tx = bytes.fromhex(_http_get_text(f"tx/{tid}/hex"))
    stripped_tx = strip_segwit_tx(raw_tx)
    if dbl_sha256(stripped_tx)[::-1].hex() != tid:
        raise BtcSpvError("stripped tx double-SHA256 mismatch with txid", error_code="E_TXID_MISMATCH")

    # Fetch paired coinbase (tx index 0 in same block)
    cb_txid = _http_get_text(f"block/{block_hash}/txid/0")
    cb_mp = _http_get_json(f"tx/{cb_txid}/merkle-proof")
    cb_branch = [str(h).lower() for h in cb_mp["merkle"]]
    cb_raw = bytes.fromhex(_http_get_text(f"tx/{cb_txid}/hex"))
    cb_stripped = strip_segwit_tx(cb_raw)

    # Fetch anchor block (btc_height - 1), its 11-block MTP window, epoch start, and `confs` confirming headers
    anchor_h = btc_height - 1
    epoch_start_h = (anchor_h // 2016) * 2016

    def _get_header_at(h: int) -> tuple[bytes, dict[str, Any]]:
        bhash = _http_get_text(f"block-height/{h}")
        raw80 = bytes.fromhex(_http_get_text(f"block/{bhash}/header"))
        info = parse_btc_header(raw80)
        if info["block_hash"] != bhash:
            raise BtcSpvError(f"Bitcoin header hash mismatch at height {h}", error_code="E_HEADER_HASH")
        if not info["pow_ok"]:
            raise BtcSpvError(f"Bitcoin header PoW invalid at height {h}", error_code="E_HEADER_POW")
        return raw80, info

    anchor_raw, anchor_info = _get_header_at(anchor_h)
    epoch_raw, epoch_info = _get_header_at(epoch_start_h)
    recent_times: list[int] = []
    for h in range(max(0, anchor_h - 10), anchor_h + 1):
        if h == anchor_h:
            recent_times.append(int(anchor_info["n_time"]))
        else:
            _, hi = _get_header_at(h)
            recent_times.append(int(hi["n_time"]))

    batch_headers_hex: list[str] = []
    batch_infos: list[dict[str, Any]] = []
    prev_hash = anchor_info["hash_internal"]
    for h in range(btc_height, btc_height + confs):
        raw80, info = _get_header_at(h)
        if info["prev_hash_internal"] != prev_hash:
            raise BtcSpvError(f"Bitcoin header chain link broken at height {h}", error_code="E_CHAIN_BREAK")
        batch_headers_hex.append(raw80.hex())
        batch_infos.append({"height": h, "raw80": raw80, **info})
        prev_hash = info["hash_internal"]

    outs = parse_stripped_tx_outputs(stripped_tx)
    if not (0 <= target_vout < len(outs)):
        raise BtcSpvError(f"target_vout {target_vout} out of range (0..{len(outs) - 1})", error_code="E_BAD_VOUT")

    bundle = {
        "schema": "valun-btc-spv-bundle/1",
        "network": "bitcoin-mainnet",
        "txid": tid,
        "btc_height": btc_height,
        "block_hash": block_hash,
        "tx_index": tx_index,
        "target_vout": target_vout,
        "value_sats": outs[target_vout]["value_sats"],
        "scriptpubkey_hex": outs[target_vout]["scriptpubkey_hex"],
        "scriptpubkey_address": tx_json["vout"][target_vout].get("scriptpubkey_address", ""),
        "stripped_tx_hex": stripped_tx.hex(),
        "tx_merkle_branch": tx_branch,
        "coinbase_txid": cb_txid,
        "coinbase_stripped_hex": cb_stripped.hex(),
        "coinbase_merkle_branch": cb_branch,
        "anchor_height": anchor_h,
        "anchor_header_hex": anchor_raw.hex(),
        "epoch_start_height": epoch_start_h,
        "epoch_start_time": int(epoch_info["n_time"]),
        "anchor_recent_times": recent_times,
        "init_cum_work_hex": f"{int(init_cum_work):064x}",
        "append_headers_hex": batch_headers_hex,
        "confs": confs,
    }
    return verify_and_build_ergo_spv_proofs(bundle)


def verify_and_build_ergo_spv_proofs(bundle: dict[str, Any]) -> dict[str, Any]:
    """Statelessly verify every Bitcoin PoW header, Merkle branch, CVE-2017-12842 coinbase,
    and generate bit-exact Ergo `ScorexBatchAVLProver` proofs for `BitcoinHeaderRelay` + `V14`!
    """
    tid = str(bundle["txid"]).lower()
    btc_height = int(bundle["btc_height"])
    tx_index = int(bundle["tx_index"])
    target_vout = int(bundle["target_vout"])
    stripped_tx = bytes.fromhex(bundle["stripped_tx_hex"])
    cb_stripped = bytes.fromhex(bundle["coinbase_stripped_hex"])
    tx_branch = [str(x).lower() for x in bundle["tx_merkle_branch"]]
    cb_branch = [str(x).lower() for x in bundle["coinbase_merkle_branch"]]

    if dbl_sha256(stripped_tx)[::-1].hex() != tid:
        raise BtcSpvError("stripped_tx double-SHA256 does not match txid", error_code="E_TXID_MISMATCH")
    if not verify_cve_2017_12842_coinbase(cb_stripped):
        raise BtcSpvError("coinbase failed CVE-2017-12842 5-predicate guard", error_code="E_BAD_COINBASE")
    if len(tx_branch) != len(cb_branch) or not (1 <= len(tx_branch) <= 16):
        raise BtcSpvError("Merkle branch depth mismatch or outside 1..16", error_code="E_BAD_MERKLE_DEPTH")

    anchor_h = int(bundle["anchor_height"])
    anchor_info = parse_btc_header(bytes.fromhex(bundle["anchor_header_hex"]))
    if not anchor_info["pow_ok"]:
        raise BtcSpvError("anchor header PoW invalid", error_code="E_ANCHOR_POW")
    epoch_start_time = int(bundle["epoch_start_time"])
    recent_times = [int(t) for t in bundle["anchor_recent_times"]]
    init_work = int(bundle["init_cum_work_hex"], 16)

    # 1. Build initial `BitcoinHeaderRelay` Scorex AVL+ tree seeded at `anchor_height`
    prover = ScorexBatchAVLProver(key_length=8, value_length_opt=96)
    ak, av = relay_avl_entry(anchor_h, anchor_info, init_work)
    prover.insert(ak, av)
    prover.generate_proof()  # commit genesis tree state
    genesis_digest33 = prover.digest()

    # 2. Verify and batch-insert all confirming headers (`btc_height .. btc_height + confs - 1`)
    append_headers_hex_list = [str(x).lower() for x in bundle["append_headers_hex"]]
    if not (1 <= len(append_headers_hex_list) <= 6):
        raise BtcSpvError("append_headers_hex must contain 1..6 Bitcoin headers", error_code="E_BAD_CONFS")
    append_headers_raw = b""
    cur_hash = anchor_info["hash_internal"]
    cur_work = init_work
    if not (0 < cur_work <= MAX_SIGNED_BIGINT_255):
        raise BtcSpvError("init_cum_work outside signed Ergo BigInt domain (0, 2^255-1]", error_code="E_WORK_OVERFLOW")
    cur_win = list(recent_times)
    if not (1 <= len(cur_win) <= 11):
        raise BtcSpvError("anchor_recent_times must have 1..11 timestamps", error_code="E_MTP")
    cur_h = anchor_h
    cur_nbits = int(anchor_info["n_bits"])
    cur_ep = epoch_start_time
    target_hdr_info: dict[str, Any] | None = None

    for idx, h_hex in enumerate(append_headers_hex_list):
        raw80 = bytes.fromhex(h_hex)
        info = parse_btc_header(raw80)
        next_h = cur_h + 1
        if not info["pow_ok"]:
            raise BtcSpvError(f"append header {next_h} failed PoW", error_code="E_APPEND_POW")
        if info["prev_hash_internal"] != cur_hash:
            raise BtcSpvError(f"append header {next_h} prevHash mismatch", error_code="E_CHAIN_LINK")
        # Bitcoin Core MTP check
        if sum(1 for ts in cur_win if ts < info["n_time"]) <= len(cur_win) // 2:
            raise BtcSpvError(f"append header {next_h} violated MedianTimePast", error_code="E_MTP")
        # T2-06: Enforce Bitcoin Core 2016-block difficulty retargeting & epoch rollover cleanly!
        if next_h % 2016 == 0:
            if not verify_btc_retarget_rule(
                prev_nbits=cur_nbits,
                prev_time=cur_win[-1],
                epoch_start_time=cur_ep,
                new_nbits=int(info["n_bits"]),
            ):
                raise BtcSpvError(f"append header {next_h} failed 2016-block retarget rule", error_code="E_RETARGET")
            cur_ep = int(info["n_time"])
        elif int(info["n_bits"]) != cur_nbits:
            raise BtcSpvError(f"append header {next_h} unexpected mid-epoch nBits change", error_code="E_NBITS")
        cur_work += int(info["work"])
        if cur_work > MAX_SIGNED_BIGINT_255:
            raise BtcSpvError("cumulative chainwork exceeded 2^255-1", error_code="E_WORK_OVERFLOW")
        cur_win = (cur_win[1:] + [int(info["n_time"])]) if len(cur_win) == 11 else (cur_win + [int(info["n_time"])])
        cur_h = next_h
        cur_nbits = int(info["n_bits"])
        cur_hash = info["hash_internal"]
        append_headers_raw += raw80
        k8, v96 = relay_avl_entry(cur_h, info, cur_work)
        prover.insert(k8, v96)
        if cur_h == btc_height:
            target_hdr_info = info

    if target_hdr_info is None:
        raise BtcSpvError(f"target btc_height {btc_height} not in append_headers_hex", error_code="E_MISSING_TARGET_HDR")

    append_avl_proof = prover.generate_proof()
    tip_digest33 = prover.digest()

    # 3. Verify paired Merkle proofs against target block's authentic header Merkle root!
    tx_root = compute_merkle_root(dbl_sha256(stripped_tx), tx_index, tx_branch)
    cb_root = compute_merkle_root(dbl_sha256(cb_stripped), 0, cb_branch)
    expected_root = target_hdr_info["merkle_root_internal"]
    if tx_root != expected_root or cb_root != expected_root:
        raise BtcSpvError("paired TX/coinbase Merkle root does not match Bitcoin block header!", error_code="E_MERKLE_MISMATCH")

    # 4. Generate Scorex AVL+ lookup proof for `be64(btc_height + 1)` on the post-append tree!
    lookup_val = prover.lookup(struct.pack(">Q", btc_height + 1))
    if lookup_val is None or len(lookup_val) != 96 or lookup_val[32:64] != expected_root:
        raise BtcSpvError("AVL+ lookup failed to recover authenticated Bitcoin Merkle root", error_code="E_AVL_LOOKUP")
    avl_lookup_proof = prover.generate_proof()

    # 5. Parse output & strictly cross-check any caller-supplied metadata against cryptographically derived fields (T2-06!)
    outs = parse_stripped_tx_outputs(stripped_tx)
    if not (0 <= target_vout < len(outs)):
        raise BtcSpvError(f"target_vout {target_vout} out of range (0..{len(outs) - 1})", error_code="E_BAD_VOUT")
    target_out = outs[target_vout]
    derived_block_hash = str(target_hdr_info["block_hash"])
    derived_cb_txid = dbl_sha256(cb_stripped)[::-1].hex()
    derived_confs = cur_h - btc_height + 1

    if bundle.get("block_hash") is not None and str(bundle["block_hash"]).lower() != derived_block_hash:
        raise BtcSpvError("claimed block_hash does not match verified target header hash", error_code="E_METADATA_MISMATCH")
    if bundle.get("coinbase_txid") is not None and str(bundle["coinbase_txid"]).lower() != derived_cb_txid:
        raise BtcSpvError("claimed coinbase_txid does not match stripped coinbase double-SHA256", error_code="E_METADATA_MISMATCH")
    if bundle.get("value_sats") is not None and int(bundle["value_sats"]) != int(target_out["value_sats"]):
        raise BtcSpvError("claimed value_sats does not match parsed stripped_tx output", error_code="E_METADATA_MISMATCH")
    if bundle.get("scriptpubkey_hex") is not None and str(bundle["scriptpubkey_hex"]).lower() != str(target_out["scriptpubkey_hex"]):
        raise BtcSpvError("claimed scriptpubkey_hex does not match parsed stripped_tx output", error_code="E_METADATA_MISMATCH")
    if bundle.get("confs") is not None and int(bundle["confs"]) != derived_confs:
        raise BtcSpvError("claimed confs does not match verified PoW header depth", error_code="E_METADATA_MISMATCH")

    genesis_regs = make_relay_registers(
        tip_hash_internal=anchor_info["hash_internal"],
        tip_height=anchor_h,
        current_nbits=int(anchor_info["n_bits"]),
        epoch_start_time=epoch_start_time,
        recent_times=recent_times,
        cum_work=init_work,
        avl_digest33=genesis_digest33,
    )
    tip_regs = make_relay_registers(
        tip_hash_internal=cur_hash,
        tip_height=cur_h,
        current_nbits=cur_nbits,
        epoch_start_time=cur_ep,
        recent_times=cur_win,
        cum_work=cur_work,
        avl_digest33=tip_digest33,
    )
    relay_append_ext = {
        "0": sigma_coll_byte(append_headers_raw),
        "1": sigma_coll_byte(append_avl_proof),
        "2": sigma_coll_long([0]),
    }
    v14_path1_ext = pack_v14_spv_extension(
        stripped_tx=stripped_tx,
        tx_merkle_branch_display=tx_branch,
        coinbase_stripped=cb_stripped,
        coinbase_merkle_branch_display=cb_branch,
        btc_height=btc_height,
        tx_index=tx_index,
        target_vout=target_vout,
        avl_lookup_proof=avl_lookup_proof,
    )

    # Return ONLY cryptographically derived fields (never blind `**bundle` echo!)
    return {
        "schema": "valun-btc-spv-bundle/1",
        "network": "bitcoin-mainnet",
        "txid": tid,
        "btc_height": btc_height,
        "block_hash": derived_block_hash,
        "tx_index": tx_index,
        "target_vout": target_vout,
        "value_sats": int(target_out["value_sats"]),
        "scriptpubkey_hex": str(target_out["scriptpubkey_hex"]),
        "scriptpubkey_address": str(bundle.get("scriptpubkey_address") or ""),
        "stripped_tx_hex": stripped_tx.hex(),
        "tx_merkle_branch": tx_branch,
        "coinbase_txid": derived_cb_txid,
        "coinbase_stripped_hex": cb_stripped.hex(),
        "coinbase_merkle_branch": cb_branch,
        "anchor_height": anchor_h,
        "anchor_header_hex": bytes.fromhex(bundle["anchor_header_hex"]).hex(),
        "epoch_start_height": (anchor_h // 2016) * 2016,
        "epoch_start_time": epoch_start_time,
        "tip_epoch_start_time": cur_ep,
        "anchor_recent_times": recent_times,
        "init_cum_work_hex": f"{init_work:064x}",
        "append_headers_hex": append_headers_hex_list,
        "confs": derived_confs,
        "verified": True,
        "merkle_depth": len(tx_branch),
        "cve_2017_12842_coinbase_verified": True,
        "pow_headers_verified": len(append_headers_hex_list),
        "tip_height": cur_h,
        "block_cum_work_hex": lookup_val[64:96].hex(),
        "tip_cum_work_hex": f"{cur_work:064x}",
        "target_output": target_out,
        "ergo_relay_genesis_digest_hex": genesis_digest33.hex(),
        "ergo_relay_tip_digest_hex": tip_digest33.hex(),
        "ergo_relay_genesis_registers": genesis_regs,
        "ergo_relay_tip_registers": tip_regs,
        "ergo_relay_append_extension": relay_append_ext,
        "ergo_relay_append_avl_proof_bytes": len(append_avl_proof),
        "ergo_v14_path1_extension": v14_path1_ext,
        "ergo_v14_avl_lookup_proof_bytes": len(avl_lookup_proof),
    }


# ---------------------------------------------------------------------------
# 4. Continuous Permissionless `BitcoinHeaderRelay` Tip-Advancer (0 B Proofs!)
# ---------------------------------------------------------------------------

CANONICAL_MAINNET_RELAY_NFT_ID = "18ebfc4778bddb89f8abcd180fb3c1d355bffb69ce0c9509f5b4d6c8a8d00e1f"
CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT = 978287
CANONICAL_MAINNET_RELAY_INIT_CUM_WORK = 1 << 80


def decode_sigma_big_int(serialized_hex: str) -> int:
    """Decode Ergo Sigma SBigInt constant (`0x06 || vlq_len || signed_big_endian_bytes`)."""
    raw = bytes.fromhex(serialized_hex)
    if len(raw) < 3 or raw[0] != 0x06:
        raise BtcSpvError("expected Sigma SBigInt type byte 0x06", error_code="E_BAD_SIGMA_BIGINT")
    length = 0
    shift = 0
    pos = 1
    while pos < len(raw):
        b = raw[pos]
        pos += 1
        length |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    payload = raw[pos : pos + length]
    if len(payload) != length:
        raise BtcSpvError("truncated Sigma SBigInt payload", error_code="E_BAD_SIGMA_BIGINT")
    return int.from_bytes(payload, "big", signed=True)


def fetch_btc_tip_height() -> int:
    """Fetch current real-time Bitcoin Mainnet tip height (`mempool.space` with `blockstream.info` fallback)."""
    return int(_http_get_text("blocks/tip/height"))


def fetch_btc_header_at_height(height: int) -> tuple[bytes, dict[str, Any]]:
    """Fetch & PoW-verify the authentic 80-byte Bitcoin Mainnet header at exact `height`."""
    bhash = _http_get_text(f"block-height/{int(height)}")
    raw80 = bytes.fromhex(_http_get_text(f"block/{bhash}/header"))
    info = parse_btc_header(raw80)
    if info["block_hash"] != bhash:
        raise BtcSpvError(f"Bitcoin header hash mismatch at height {height}", error_code="E_HEADER_HASH")
    if not info["pow_ok"]:
        raise BtcSpvError(f"Bitcoin header PoW invalid at height {height}", error_code="E_HEADER_POW")
    return raw80, info


def fetch_btc_headers_range(
    start_height: int,
    end_height: int,
    *,
    cached_headers: dict[int, bytes] | None = None,
) -> dict[int, bytes]:
    """Fetch & PoW-verify inclusive `[start_height..end_height]` 80B headers, reusing any cached headers."""
    out: dict[int, bytes] = dict(cached_headers or {})
    for h in range(int(start_height), int(end_height) + 1):
        if h not in out:
            raw80, _ = fetch_btc_header_at_height(h)
            out[h] = raw80
    return out


def verify_btc_retarget_rule(
    *,
    prev_nbits: int,
    prev_time: int,
    epoch_start_time: int,
    new_nbits: int,
) -> bool:
    """Bit-exact Bitcoin Core & `v14_bitcoin_header_relay.es` 2016-block difficulty retarget check."""
    raw_span = int(prev_time) - int(epoch_start_time)
    clamped = max(302_400, min(4_838_400, raw_span))
    old_tgt = nbits_to_target(prev_nbits)
    calc_tgt = (old_tgt * clamped) // 1_209_600
    exp_tgt = min(BTC_MAINNET_POW_LIMIT, calc_tgt)
    new_tgt = nbits_to_target(new_nbits)
    nb_exp = (new_nbits >> 24) & 0xFF
    mant = new_nbits & 0x007FFFFF
    canon_ok = (nb_exp == 3) or (mant >= 32768)
    step = 1 << (8 * (nb_exp - 3))
    return bool(canon_ok and new_tgt <= exp_tgt and (exp_tgt - new_tgt) < step)


def reconstruct_relay_avl_prover(
    *,
    anchor_height: int,
    tip_height: int,
    init_cum_work: int,
    expected_r8_digest33: bytes,
    cached_headers: dict[int, bytes] | None = None,
    allow_network: bool = True,
) -> tuple[ScorexBatchAVLProver, int, dict[int, bytes]]:
    """Deterministically reconstruct the exact `ScorexBatchAVLProver (0x07)` state of a live
    `BitcoinHeaderRelay` box from `(anchor_height..tip_height)` and assert bit-exact `R8` digest equality!
    """
    if tip_height < anchor_height:
        raise BtcSpvError("tip_height < anchor_height", error_code="E_RELAY_ANCHOR")
    headers: dict[int, bytes] = dict(cached_headers or {})
    if allow_network:
        headers = fetch_btc_headers_range(anchor_height, tip_height, cached_headers=headers)

    prover = ScorexBatchAVLProver(key_length=8, value_length_opt=96)
    if anchor_height not in headers:
        raise BtcSpvError(f"missing anchor header at height {anchor_height}", error_code="E_MISSING_ANCHOR_HDR")
    anchor_info = parse_btc_header(headers[anchor_height])
    cur_work = int(init_cum_work)
    ak, av = relay_avl_entry(anchor_height, anchor_info, cur_work)
    prover.insert(ak, av)
    prover.generate_proof()

    cur_hash = anchor_info["hash_internal"]
    for h in range(anchor_height + 1, tip_height + 1):
        if h not in headers:
            raise BtcSpvError(f"missing Bitcoin header at height {h}", error_code="E_MISSING_HDR")
        info = parse_btc_header(headers[h])
        if not info["pow_ok"] or info["prev_hash_internal"] != cur_hash:
            raise BtcSpvError(f"header chain broken at height {h}", error_code="E_CHAIN_BREAK")
        cur_work += int(info["work"])
        k8, v96 = relay_avl_entry(h, info, cur_work)
        prover.insert(k8, v96)
        cur_hash = info["hash_internal"]

    if tip_height > anchor_height:
        prover.generate_proof()

    got = prover.digest()
    if got != expected_r8_digest33:
        raise BtcSpvError(
            f"reconstructed relay AVL+ digest {got.hex()} != on-chain R8 digest {expected_r8_digest33.hex()}",
            error_code="E_RELAY_AVL_MISMATCH",
        )
    return prover, cur_work, headers


def build_relay_tip_advance_tx(
    *,
    relay_box: dict[str, Any],
    next_headers_raw80: list[bytes],
    prover: ScorexBatchAVLProver,
    creation_height: int,
    sponsor_utxos: list[dict[str, Any]] | None = None,
    miner_fee_nanoerg: int = 1_000_000,
) -> dict[str, Any]:
    """Build a permissionless `0 B`-proof Ergo `BitcoinHeaderRelay` batch-append TX (`1..6` Bitcoin PoW headers).

    `INPUTS(0)` (the live `BitcoinHeaderRelay` box) requires ZERO signatures (`proofBytes == ""`).
    Any external operator can sponsor `miner_fee_nanoerg` (`0.001 ERG`) from any P2PK UTXO.
    """
    from .ergo_mainnet import decode_sigma_coll_byte, decode_sigma_coll_long
    from .ergo_sigma_prover import compute_tx_id
    from .ergo_tx import ERGO_MINER_FEE_TREE_HEX, compute_ergo_box_id

    if not (1 <= len(next_headers_raw80) <= 6):
        raise BtcSpvError("batch size must be 1..6 Bitcoin headers", error_code="E_BAD_BATCH_SIZE")

    raw_regs = relay_box.get("additionalRegisters") or {}
    norm_regs: dict[str, str] = {}
    for k, v in raw_regs.items():
        if isinstance(v, dict) and isinstance(v.get("serializedValue"), str):
            norm_regs[k] = v["serializedValue"]
        elif isinstance(v, str):
            norm_regs[k] = v

    tip_hash = decode_sigma_coll_byte(norm_regs["R4"])
    tip_meta = decode_sigma_coll_long(norm_regs["R5"])
    recent_times = decode_sigma_coll_long(norm_regs["R6"])
    cum_work = decode_sigma_big_int(norm_regs["R7"])
    r8_bytes = bytes.fromhex(norm_regs["R8"])
    if (
        len(r8_bytes) != 38
        or r8_bytes[0] != 0x64
        or r8_bytes[34] != 0x07
        or r8_bytes[35] != 0x08
        or r8_bytes[36] != 0x01
        or r8_bytes[37] not in (0x60, 0x6C)
    ):
        raise BtcSpvError("invalid R8 AvlTree register on relay box", error_code="E_BAD_RELAY_R8")
    entry_len = r8_bytes[37]
    if prover.value_length_opt != entry_len:
        raise BtcSpvError(
            f"prover value_length_opt {prover.value_length_opt} != relay R8 entry length {entry_len}",
            error_code="E_AVL_VLEN",
        )
    r8_digest33 = r8_bytes[1:34]
    if prover.digest() != r8_digest33:
        raise BtcSpvError(
            f"prover digest {prover.digest().hex()} != relay R8 digest {r8_digest33.hex()}",
            error_code="E_RELAY_AVL_MISMATCH",
        )

    # T2-07: Work on a deep copy of `prover` first so any sponsor/validation failure NEVER mutates caller's prover!
    import copy

    staged_prover = copy.deepcopy(prover)

    cur_h, cur_nbits, cur_ep = int(tip_meta[0]), int(tip_meta[1]), int(tip_meta[2])
    cur_hash = tip_hash
    cur_work = int(cum_work)
    if not (0 < cur_work <= MAX_SIGNED_BIGINT_255):
        raise BtcSpvError("relay cum_work outside signed BigInt range", error_code="E_WORK_OVERFLOW")
    cur_win = list(recent_times)
    start_h = cur_h
    appended_hashes: list[str] = []

    concat_headers = bytearray()
    for raw80 in next_headers_raw80:
        info = parse_btc_header(raw80)
        next_h = cur_h + 1
        if not info["pow_ok"]:
            raise BtcSpvError(f"Bitcoin header #{next_h} failed PoW target", error_code="E_APPEND_POW")
        if info["prev_hash_internal"] != cur_hash:
            raise BtcSpvError(f"Bitcoin header #{next_h} prevHash mismatch", error_code="E_CHAIN_LINK")
        if sum(1 for ts in cur_win if ts < info["n_time"]) <= len(cur_win) // 2:
            raise BtcSpvError(f"Bitcoin header #{next_h} violated MedianTimePast", error_code="E_MTP")
        if next_h % 2016 == 0:
            if not verify_btc_retarget_rule(
                prev_nbits=cur_nbits,
                prev_time=cur_win[-1],
                epoch_start_time=cur_ep,
                new_nbits=int(info["n_bits"]),
            ):
                raise BtcSpvError(f"Bitcoin header #{next_h} failed 2016-block retarget rule", error_code="E_RETARGET")
            cur_ep = int(info["n_time"])
        elif int(info["n_bits"]) != cur_nbits:
            raise BtcSpvError(f"Bitcoin header #{next_h} unexpected mid-epoch nBits change", error_code="E_NBITS")

        cur_work += int(info["work"])
        if cur_work > MAX_SIGNED_BIGINT_255:
            raise BtcSpvError("relay cumulative chainwork exceeded 2^255-1", error_code="E_WORK_OVERFLOW")
        cur_win = (cur_win[1:] + [int(info["n_time"])]) if len(cur_win) == 11 else (cur_win + [int(info["n_time"])])
        cur_h = next_h
        cur_nbits = int(info["n_bits"])
        cur_hash = info["hash_internal"]
        concat_headers.extend(raw80)
        appended_hashes.append(info["block_hash"])
        if entry_len == 108:
            k8, v_entry = relay_avl_entry(cur_h, info, cur_work, epoch_start_time=cur_ep)
        else:
            k8, v_entry = relay_avl_entry(cur_h, info, cur_work)
        staged_prover.insert(k8, v_entry)

    avl_proof = staged_prover.generate_proof()
    new_digest33 = staged_prover.digest()
    new_regs = make_relay_registers(
        tip_hash_internal=cur_hash,
        tip_height=cur_h,
        current_nbits=cur_nbits,
        epoch_start_time=cur_ep,
        recent_times=cur_win,
        cum_work=cur_work,
        avl_digest33=new_digest33,
        value_length_opt=entry_len,
    )
    if norm_regs.get("R9") and decode_sigma_coll_byte(norm_regs["R9"]):
        new_regs["R9"] = norm_regs["R9"]
    relay_ext = {
        "0": sigma_coll_byte(bytes(concat_headers)),
        "1": sigma_coll_byte(avl_proof),
        "2": sigma_coll_long([0]),
    }

    relay_assets = [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in (relay_box.get("assets") or [])]
    out0_relay = {
        "value": int(relay_box["value"]),
        "ergoTree": str(relay_box["ergoTree"]),
        "assets": relay_assets,
        "creationHeight": int(creation_height),
        "additionalRegisters": new_regs,
    }
    outputs: list[dict[str, Any]] = [out0_relay]

    sel_sponsors: list[dict[str, Any]] = []
    if sponsor_utxos:
        pure = sorted([b for b in sponsor_utxos if not (b.get("assets") or [])], key=lambda b: int(b["value"]))
        acc = 0
        for b in pure:
            sel_sponsors.append(b)
            acc += int(b["value"])
            if acc >= miner_fee_nanoerg:
                break
        if acc < miner_fee_nanoerg:
            raise BtcSpvError(
                f"sponsor_utxos total {acc} < miner_fee {miner_fee_nanoerg}",
                error_code="E_INSUFFICIENT_SPONSOR",
            )
        change = acc - miner_fee_nanoerg
        if change >= 1_000_000:
            outputs.append(
                {
                    "value": change,
                    "ergoTree": str(sel_sponsors[0]["ergoTree"]),
                    "assets": [],
                    "creationHeight": int(creation_height),
                    "additionalRegisters": {},
                }
            )
        elif change > 0:
            # Fold sub-dust remainder cleanly into the BitcoinHeaderRelay box (succ.value >= SELF.value!)
            out0_relay["value"] += change
        outputs.append(
            {
                "value": int(miner_fee_nanoerg),
                "ergoTree": ERGO_MINER_FEE_TREE_HEX,
                "assets": [],
                "creationHeight": int(creation_height),
                "additionalRegisters": {},
            }
        )

    unsigned_tx = {
        "inputs": [{"boxId": str(relay_box["boxId"]), "extension": relay_ext}]
        + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_sponsors],
        "dataInputs": [],
        "outputs": outputs,
    }
    tx_id = compute_tx_id(unsigned_tx)
    new_relay_box_id = compute_ergo_box_id(
        value=int(out0_relay["value"]),
        ergo_tree_hex=str(out0_relay["ergoTree"]),
        creation_height=int(out0_relay["creationHeight"]),
        assets=out0_relay["assets"],
        registers=out0_relay["additionalRegisters"],
        tx_id_hex=tx_id,
        index=0,
    ).hex()

    # EIP-12 unsigned TX format (Nautilus 1-click ready!)
    def _eip12_in(box: dict[str, Any], ext: dict[str, str]) -> dict[str, Any]:
        regs = box.get("additionalRegisters") or {}
        flat = {k: (v["serializedValue"] if isinstance(v, dict) else str(v)) for k, v in regs.items()}
        return {
            "boxId": str(box["boxId"]),
            "transactionId": str(box.get("transactionId") or ""),
            "index": int(box.get("index", 0)),
            "ergoTree": str(box["ergoTree"]),
            "creationHeight": int(box.get("creationHeight", 0)),
            "value": str(int(box["value"])),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": str(int(a["amount"]))} for a in (box.get("assets") or [])],
            "additionalRegisters": flat,
            "extension": ext,
        }

    eip12_unsigned_tx = {
        "inputs": [_eip12_in(relay_box, relay_ext)] + [_eip12_in(b, {}) for b in sel_sponsors],
        "dataInputs": [],
        "outputs": [
            {
                "value": str(int(o["value"])),
                "ergoTree": o["ergoTree"],
                "assets": [{"tokenId": str(a["tokenId"]), "amount": str(int(a["amount"]))} for a in o["assets"]],
                "creationHeight": int(o["creationHeight"]),
                "additionalRegisters": o["additionalRegisters"],
            }
            for o in outputs
        ],
    }

    partially_signed_tx = {
        "id": tx_id,
        "inputs": [{"boxId": str(relay_box["boxId"]), "spendingProof": {"proofBytes": "", "extension": relay_ext}}]
        + [{"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": {}}} for b in sel_sponsors],
        "dataInputs": [],
        "outputs": outputs,
    }

    return {
        "ok": True,
        "schema": "valun-bitcoin-header-relay-advance/1",
        "tx_id": tx_id,
        "relay_nft_id": relay_assets[0]["tokenId"] if relay_assets else "",
        "relay_proof_bytes": 0,
        "permissionless": True,
        "from_btc_height": start_h,
        "to_btc_height": cur_h,
        "headers_appended": len(next_headers_raw80),
        "appended_block_hashes": appended_hashes,
        "new_tip_hash": cur_hash[::-1].hex(),
        "new_cum_work_hex": f"{cur_work:064x}",
        "new_avl_digest_hex": new_digest33.hex(),
        "avl_proof_bytes": len(avl_proof),
        "new_relay_box_id": new_relay_box_id,
        "new_relay_box": {**out0_relay, "boxId": new_relay_box_id, "transactionId": tx_id, "index": 0},
        "unsigned_tx": unsigned_tx,
        "eip12_unsigned_tx": eip12_unsigned_tx,
        "partially_signed_tx": partially_signed_tx,
    }


def build_bounty_relay_advance_tx(
    *,
    relay_box: dict[str, Any],
    bounty_box: dict[str, Any],
    relayer_payout_ergo_tree_hex: str,
    next_headers_raw80: list[bytes],
    prover: ScorexBatchAVLProver,
    creation_height: int,
    miner_fee_nanoerg: int = 1_000_000,
) -> dict[str, Any]:
    """Build a 100% ZERO-SIGNATURE, `$0.000 ERG` GASLESS self-subsidizing `BitcoinHeaderRelay + V14B`
    tip-bounty claim TX (`IN(0)` relay = 0 B proof, `IN(1)` V14B bounty = 0 B proof)!

    Any external relayer holding ZERO ERG advances `1..6` real Bitcoin Mainnet PoW headers and
    receives deterministic net ERG profit directly at `relayer_payout_ergo_tree_hex`!
    """
    from .ergo_mainnet import decode_sigma_coll_long
    from .ergo_sigma_prover import compute_tx_id
    from .ergo_tx import ERGO_MINER_FEE_TREE_HEX, compute_ergo_box_id

    adv = build_relay_tip_advance_tx(
        relay_box=relay_box,
        next_headers_raw80=next_headers_raw80,
        prover=prover,
        creation_height=creation_height,
        sponsor_utxos=None,
        miner_fee_nanoerg=miner_fee_nanoerg,
    )
    bregs = bounty_box.get("additionalRegisters") or {}
    norm_b: dict[str, str] = {}
    for k, v in bregs.items():
        if isinstance(v, dict) and isinstance(v.get("serializedValue"), str):
            norm_b[k] = v["serializedValue"]
        elif isinstance(v, str):
            norm_b[k] = v

    r5 = decode_sigma_coll_long(norm_b["R5"])
    bounty_per_hdr, max_per_tx, min_floor, max_target, high_water, total_paid = [int(x) for x in r5]
    old_tip = int(adv["from_btc_height"])
    new_tip = int(adv["to_btc_height"])
    if old_tip < high_water or new_tip <= high_water:
        raise BtcSpvError(
            f"relay tip {old_tip}->{new_tip} does not advance past V14B highWaterTipHeight {high_water}",
            error_code="E_BOUNTY_STALE_OR_REPLAY",
        )
    capped_new_tip = min(new_tip, max_target)
    paid_headers = capped_new_tip - high_water
    if not (1 <= paid_headers <= 6):
        raise BtcSpvError(f"paid_headers {paid_headers} outside 1..6 (max_target={max_target})", error_code="E_BOUNTY_TARGET_REACHED")

    allowed_payout = min(paid_headers * bounty_per_hdr, max_per_tx)
    bounty_val = int(bounty_box["value"])
    max_available = bounty_val - min_floor
    if max_available < miner_fee_nanoerg:
        raise BtcSpvError(
            f"V14B bounty vault balance {bounty_val} too close to minReserveFloor {min_floor}",
            error_code="E_BOUNTY_FLOOR_REACHED",
        )
    actual_payout = min(allowed_payout, max_available)
    if actual_payout < miner_fee_nanoerg:
        raise BtcSpvError(
            f"allowed_payout {actual_payout} < miner_fee {miner_fee_nanoerg} (advance more headers in batch!)",
            error_code="E_BOUNTY_BELOW_FEE",
        )
    net_profit = actual_payout - miner_fee_nanoerg
    bounty_next_val = bounty_val - actual_payout
    if 0 < net_profit < 1_000_000:
        # Sub-dust profit stays in V14B bounty continuation so TX remains 100% consensus-valid
        bounty_next_val += net_profit
        net_profit = 0

    relay_out0 = adv["unsigned_tx"]["outputs"][0]
    relay_ext = adv["unsigned_tx"]["inputs"][0]["extension"]
    bounty_ext = {"0": sigma_byte(0)}
    bounty_assets = [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in (bounty_box.get("assets") or [])]
    bounty_out1 = {
        "value": bounty_next_val,
        "ergoTree": str(bounty_box["ergoTree"]),
        "assets": bounty_assets,
        "creationHeight": int(creation_height),
        "additionalRegisters": {
            "R4": norm_b["R4"],
            "R5": sigma_coll_long([bounty_per_hdr, max_per_tx, min_floor, max_target, capped_new_tip, total_paid + paid_headers]),
        },
    }
    outputs: list[dict[str, Any]] = [relay_out0, bounty_out1]
    if net_profit >= 1_000_000:
        outputs.append(
            {
                "value": net_profit,
                "ergoTree": str(relayer_payout_ergo_tree_hex),
                "assets": [],
                "creationHeight": int(creation_height),
                "additionalRegisters": {},
            }
        )
    outputs.append(
        {
            "value": int(miner_fee_nanoerg),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": int(creation_height),
            "additionalRegisters": {},
        }
    )

    unsigned_tx = {
        "inputs": [
            {"boxId": str(relay_box["boxId"]), "extension": relay_ext},
            {"boxId": str(bounty_box["boxId"]), "extension": bounty_ext},
        ],
        "dataInputs": [],
        "outputs": outputs,
    }
    tx_id = compute_tx_id(unsigned_tx)
    new_relay_id = compute_ergo_box_id(
        value=int(relay_out0["value"]),
        ergo_tree_hex=str(relay_out0["ergoTree"]),
        creation_height=int(creation_height),
        assets=relay_out0["assets"],
        registers=relay_out0["additionalRegisters"],
        tx_id_hex=tx_id,
        index=0,
    ).hex()
    new_bounty_id = compute_ergo_box_id(
        value=int(bounty_out1["value"]),
        ergo_tree_hex=str(bounty_out1["ergoTree"]),
        creation_height=int(creation_height),
        assets=bounty_out1["assets"],
        registers=bounty_out1["additionalRegisters"],
        tx_id_hex=tx_id,
        index=1,
    ).hex()

    # BOTH INPUTS ARE 0 B PROOFS -> COMPLETE, READY-TO-BROADCAST `signed_tx` WITH ZERO SIGNATURES!
    signed_tx = {
        "id": tx_id,
        "inputs": [
            {"boxId": str(relay_box["boxId"]), "spendingProof": {"proofBytes": "", "extension": relay_ext}},
            {"boxId": str(bounty_box["boxId"]), "spendingProof": {"proofBytes": "", "extension": bounty_ext}},
        ],
        "dataInputs": [],
        "outputs": outputs,
    }
    return {
        "ok": True,
        "schema": "valun-v14b-zero-sig-bounty-relay-claim/1",
        "tx_id": tx_id,
        "total_signatures_required": 0,
        "relayer_wallet_erg_required": 0,
        "relay_proof_bytes": 0,
        "bounty_proof_bytes": 0,
        "from_btc_height": old_tip,
        "to_btc_height": new_tip,
        "paid_headers": paid_headers,
        "high_water_after": capped_new_tip,
        "total_headers_paid_after": total_paid + paid_headers,
        "gross_bounty_claimed_nanoerg": actual_payout,
        "miner_fee_paid_from_bounty_nanoerg": int(miner_fee_nanoerg),
        "relayer_net_profit_nanoerg": net_profit,
        "remaining_bounty_reserve_nanoerg": bounty_next_val,
        "new_tip_hash": adv["new_tip_hash"],
        "new_avl_digest_hex": adv["new_avl_digest_hex"],
        "avl_proof_bytes": adv["avl_proof_bytes"],
        "appended_block_hashes": adv["appended_block_hashes"],
        "new_relay_box_id": new_relay_id,
        "new_relay_box": {**relay_out0, "boxId": new_relay_id, "transactionId": tx_id, "index": 0},
        "new_bounty_box_id": new_bounty_id,
        "new_bounty_box": {**bounty_out1, "boxId": new_bounty_id, "transactionId": tx_id, "index": 1},
        "unsigned_tx": unsigned_tx,
        "signed_tx": signed_tx,
    }


def build_chained_catchup_and_spv_clear_plan(
    *,
    relay_box: dict[str, Any],
    prover: ScorexBatchAVLProver,
    headers_by_height: dict[int, bytes],
    target_btc_height: int,
    creation_height: int,
    bounty_box: dict[str, Any] | None = None,
    relayer_payout_ergo_tree_hex: str | None = None,
    max_hops_to_materialize: int = 3,
    miner_fee_nanoerg: int = 1_000_000,
) -> dict[str, Any]:
    """Compose a chained multi-hop `relay_advance -> relay_advance -> ...` pipeline advancing a live
    `BitcoinHeaderRelay` toward `target_btc_height` (automatically using self-subsidizing `$0 ERG`
    `V14B` bounty hops whenever funded, with each hop chaining `new_relay_box_id` into the next hop!).
    """
    from .ergo_mainnet import decode_btc_header_relay_box

    dec = decode_btc_header_relay_box(relay_box)
    if not dec.get("valid_btc_header_relay"):
        raise BtcSpvError("invalid BitcoinHeaderRelay box", error_code="E_BAD_RELAY_BOX")
    start_tip = int(dec["btc_tip_height"])
    gap = max(0, int(target_btc_height) - start_tip)
    total_hops_needed = (gap + 5) // 6 if gap > 0 else 0
    hops_to_build = min(total_hops_needed, max(1, min(6, int(max_hops_to_materialize)))) if gap > 0 else 0

    import copy

    cur_relay = relay_box
    cur_bounty = bounty_box
    cur_tip = start_tip
    cur_prover = copy.deepcopy(prover)
    raw_regs = relay_box.get("additionalRegisters") or {}
    r7_val = raw_regs.get("R7")
    r7_hex = r7_val["serializedValue"] if isinstance(r7_val, dict) else str(r7_val)
    cur_work = decode_sigma_big_int(r7_hex)
    hops: list[dict[str, Any]] = []
    total_bounty_profit = 0

    def _advance_cur_prover(start_h: int, batch: list[bytes]) -> None:
        nonlocal cur_work
        for idx_b, raw80 in enumerate(batch, start=1):
            h_info = parse_btc_header(raw80)
            cur_work += int(h_info["work"])
            k8, v_entry = relay_avl_entry(start_h + idx_b, h_info, cur_work)
            cur_prover.insert(k8, v_entry)
        cur_prover.generate_proof()

    for hop_idx in range(hops_to_build):
        take = min(6, int(target_btc_height) - cur_tip)
        if take <= 0:
            break
        batch_raw = []
        for h in range(cur_tip + 1, cur_tip + take + 1):
            if h not in headers_by_height:
                raise BtcSpvError(f"missing header for chained catchup hop at height {h}", error_code="E_MISSING_HDR")
            batch_raw.append(headers_by_height[h])

        used_bounty = False
        if cur_bounty is not None and relayer_payout_ergo_tree_hex:
            try:
                hop_pkg = build_bounty_relay_advance_tx(
                    relay_box=cur_relay,
                    bounty_box=cur_bounty,
                    relayer_payout_ergo_tree_hex=relayer_payout_ergo_tree_hex,
                    next_headers_raw80=batch_raw,
                    prover=cur_prover,
                    creation_height=creation_height,
                    miner_fee_nanoerg=miner_fee_nanoerg,
                )
                used_bounty = True
                _advance_cur_prover(cur_tip, batch_raw)
                cur_relay = hop_pkg["new_relay_box"]
                cur_bounty = hop_pkg["new_bounty_box"]
                total_bounty_profit += int(hop_pkg["relayer_net_profit_nanoerg"])
                hops.append({"hop_index": hop_idx + 1, "mode": "V14B_ZERO_SIG_SELF_SUBSIDIZED", **hop_pkg})
                cur_tip = int(hop_pkg["to_btc_height"])
                continue
            except BtcSpvError:
                pass

        hop_pkg = build_relay_tip_advance_tx(
            relay_box=cur_relay,
            next_headers_raw80=batch_raw,
            prover=cur_prover,
            creation_height=creation_height,
            sponsor_utxos=None,
            miner_fee_nanoerg=miner_fee_nanoerg,
        )
        _advance_cur_prover(cur_tip, batch_raw)
        cur_relay = hop_pkg["new_relay_box"]
        hops.append({"hop_index": hop_idx + 1, "mode": "PERMISSIONLESS_SPONSORED_0B", **hop_pkg})
        cur_tip = int(hop_pkg["to_btc_height"])

    return {
        "ok": True,
        "schema": "valun-btc-spv-chained-catchup-plan/1",
        "start_btc_tip_height": start_tip,
        "target_btc_height": int(target_btc_height),
        "total_blocks_behind": gap,
        "total_6header_hops_needed": total_hops_needed,
        "materialized_hops_count": len(hops),
        "materialized_to_btc_height": cur_tip,
        "remaining_blocks_after_plan": max(0, int(target_btc_height) - cur_tip),
        "final_chained_relay_box_id": cur_relay.get("boxId"),
        "final_chained_relay_box": cur_relay,
        "final_chained_bounty_box": cur_bounty,
        "total_relayer_net_profit_nanoerg": total_bounty_profit,
        "hops": hops,
    }
