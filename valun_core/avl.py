"""Byte-for-byte Ergo / Scorex AVL+ authenticated dictionary (BatchAVLProver & Verifier).

Exact node label specification matching `scorex.crypto.authds.avltree.batch` and `ergo_avltree_rust`:
- Leaf label:     BLAKE2b256(0x00 || key(32B) || value || next_node_key(32B))
- Internal label: BLAKE2b256(0x01 || u8(balance_i8) || left_label(32B) || right_label(32B))
- Empty tree:     Single sentinel leaf key=0x00*32, value=b"", next_key=0xFF*32, height=0
                  -> 33-byte digest: 4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900
- Digest33:       root_label(32B) || height(1B)

Supports insert, update, insert_or_update, lookup, and compact standalone Merkle lookup proof
generation & stateless verification (for Basis tracker commitments, V14/V19 AVL+ anchors, and FP-03/FP-04).
"""

from __future__ import annotations

from dataclasses import dataclass

from .cbor import blake2b256

KEY_LENGTH = 32
NEG_INF_KEY = b"\x00" * KEY_LENGTH
POS_INF_KEY = b"\xff" * KEY_LENGTH
SCOREX_EMPTY_DIGEST_HEX = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900"


@dataclass
class _Leaf:
    key: bytes
    value: bytes
    next_key: bytes
    _label: bytes | None = None

    def invalidate(self) -> None:
        self._label = None

    def label(self) -> bytes:
        if self._label is None:
            self._label = blake2b256(b"\x00" + self.key + self.value + self.next_key)
        return self._label


@dataclass
class _Internal:
    key: bytes  # separator key (minimum key in right subtree)
    left: _Node
    right: _Node
    balance: int = 0  # -1, 0, +1 (right_height - left_height)
    _label: bytes | None = None

    def invalidate(self) -> None:
        self._label = None

    def label(self) -> bytes:
        if self._label is None:
            bal_u8 = self.balance & 0xFF
            self._label = blake2b256(b"\x01" + bytes([bal_u8]) + self.left.label() + self.right.label())
        return self._label


_Node = _Leaf | _Internal


@dataclass(frozen=True)
class AvlLookupProof:
    """Stateless verifiable inclusion or non-membership proof against a 33-byte Scorex AVL+ digest."""

    query_key: bytes
    found: bool
    leaf_key: bytes
    leaf_value: bytes
    leaf_next_key: bytes
    # Bottom-up path of (direction: 'L'|'R' of THIS node in parent, balance: int, sibling_label: bytes)
    path: tuple[tuple[str, int, bytes], ...]
    tree_height: int

    def verify(self, expected_digest33: bytes) -> bool:
        """Verify proof against a 33-byte Scorex AVL+ digest (root_label || height)."""
        if len(expected_digest33) != 33 or len(self.query_key) != KEY_LENGTH:
            return False
        if not (0 <= int(self.tree_height) < 256):
            return False
        if len(self.leaf_key) != KEY_LENGTH or len(self.leaf_next_key) != KEY_LENGTH:
            return False
        if self.query_key == NEG_INF_KEY or self.query_key == POS_INF_KEY:
            return False
        if not (self.leaf_key < self.leaf_next_key):
            return False
        if self.leaf_key == POS_INF_KEY or self.leaf_next_key == NEG_INF_KEY:
            return False
        if self.found:
            if self.leaf_key != self.query_key:
                return False
        else:
            # Non-membership in Scorex AVL+ linked-leaf order: leaf_key < query_key < leaf_next_key
            if not (self.leaf_key < self.query_key < self.leaf_next_key):
                return False
        cur = blake2b256(b"\x00" + self.leaf_key + self.leaf_value + self.leaf_next_key)
        for side, bal, sib in self.path:
            if bal not in (-1, 0, 1) or len(sib) != 32:
                return False
            bal_u8 = bal & 0xFF
            if side == "L":
                cur = blake2b256(b"\x01" + bytes([bal_u8]) + cur + sib)
            elif side == "R":
                cur = blake2b256(b"\x01" + bytes([bal_u8]) + sib + cur)
            else:
                return False
        return cur + bytes([int(self.tree_height)]) == expected_digest33


class ScorexAvlTree:
    """Authenticated AVL+ tree producing Ergo/Scorex byte-identical 33-byte root digests."""

    def __init__(self) -> None:
        self._root: _Node = _Leaf(key=NEG_INF_KEY, value=b"", next_key=POS_INF_KEY)
        self._height: int = 0
        self._count: int = 0

    @property
    def height(self) -> int:
        return self._height

    def __len__(self) -> int:
        return self._count

    def digest(self) -> bytes:
        """Return 33-byte Scorex AVL+ root digest (32B root label || 1B height)."""
        return self._root.label() + bytes([self._height & 0xFF])

    def digest_hex(self) -> str:
        return self.digest().hex()

    def _validate_key(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LENGTH:
            raise ValueError(f"AVL key must be exactly {KEY_LENGTH} bytes")
        if key == NEG_INF_KEY or key == POS_INF_KEY:
            raise ValueError("AVL key cannot equal sentinel 0x00*32 or 0xFF*32")

    def get(self, key: bytes) -> bytes | None:
        self._validate_key(key)
        node = self._root
        while isinstance(node, _Internal):
            if key < node.key:
                node = node.left
            else:
                node = node.right
        return node.value if node.key == key else None

    def lookup_with_proof(self, key: bytes) -> AvlLookupProof:
        """Return a stateless inclusion or non-membership proof verifiable against `digest()`."""
        self._validate_key(key)
        steps: list[tuple[str, int, bytes]] = []
        node = self._root
        while isinstance(node, _Internal):
            if key < node.key:
                steps.append(("L", node.balance, node.right.label()))
                node = node.left
            else:
                steps.append(("R", node.balance, node.left.label()))
                node = node.right
        steps.reverse()
        return AvlLookupProof(
            query_key=bytes(key),
            found=(node.key == key),
            leaf_key=node.key,
            leaf_value=node.value,
            leaf_next_key=node.next_key,
            path=tuple(steps),
            tree_height=self._height,
        )

    def serialize_ergo_lookup_proof(
        self,
        key: bytes,
        *,
        value_length_opt: int | None = None,
    ) -> bytes:
        """Generate real Ergo/Scorex binary `SerializedAdProof` bytes for `AvlTree.get(key, proof)` in ErgoScript.

        Matches `scorex.crypto.authds.avltree.batch.BatchAVLProver.generateProof` bit-for-bit:
        - Post-order traversal emitting:
            0x03 || label(32B)                               for unvisited subtrees
            0x02 || [key(32B) if !prev_leaf] || next_key(32B)
                 || [u32_be(len(val)) if value_length_opt is None] || val   for visited leaves
            u8(balance_i8 & 0xFF)                            for visited internal nodes
        - 0x04 end-of-tree marker
        - LSB-first direction bitstring (`1` = went left, `0` = went right).
        """
        self._validate_key(key)
        visited_ids: set[int] = set()
        directions = bytearray()
        bit_len = 0

        def _push_bit(went_left: bool) -> None:
            nonlocal bit_len
            if (bit_len & 7) == 0:
                directions.append(1 if went_left else 0)
            elif went_left:
                directions[bit_len >> 3] |= 1 << (bit_len & 7)
            bit_len += 1

        # Scorex BatchAVLProver lookup traversal:
        # When `found` becomes True (key == r.key), step right once (bit 0) then left all the way to the leaf (bit 1).
        node = self._root
        found = False
        while True:
            visited_ids.add(id(node))
            if isinstance(node, _Leaf):
                break
            if found:
                _push_bit(True)
                node = node.left
            elif key == node.key:
                found = True
                _push_bit(False)
                node = node.right
            elif key < node.key:
                _push_bit(True)
                node = node.left
            else:
                _push_bit(False)
                node = node.right

        packed = bytearray()
        prev_leaf_avail = False

        def _pack(n: _Node) -> None:
            nonlocal prev_leaf_avail
            if id(n) not in visited_ids:
                packed.append(3)  # LABEL_IN_PACKAGED_PROOF
                packed.extend(n.label())
                prev_leaf_avail = False
                return
            if isinstance(n, _Leaf):
                packed.append(2)  # LEAF_IN_PACKAGED_PROOF
                if not prev_leaf_avail:
                    packed.extend(n.key)
                packed.extend(n.next_key)
                if value_length_opt is None:
                    packed.extend(len(n.value).to_bytes(4, "big"))
                elif len(n.value) != value_length_opt:
                    raise ValueError(
                        f"leaf value length {len(n.value)} != fixed value_length_opt {value_length_opt}"
                    )
                packed.extend(n.value)
                prev_leaf_avail = True
            else:
                _pack(n.left)
                _pack(n.right)
                packed.append(n.balance & 0xFF)

        _pack(self._root)
        packed.append(4)  # END_OF_TREE_IN_PACKAGED_PROOF
        packed.extend(directions)
        return bytes(packed)

    def insert(self, key: bytes, value: bytes) -> None:
        """Insert a new key -> value; raises KeyError if key already exists."""
        self._validate_key(key)
        new_root, grew, inserted = self._insert_rec(self._root, bytes(key), bytes(value), allow_update=False)
        self._root = new_root
        if grew:
            self._height += 1
        if inserted:
            self._count += 1

    def update(self, key: bytes, value: bytes) -> None:
        """Update an existing key -> value; raises KeyError if key does not exist."""
        self._validate_key(key)
        self._update_rec(self._root, bytes(key), bytes(value))

    def insert_or_update(self, key: bytes, value: bytes) -> None:
        """JVM/Basis-compatible insert-or-update semantics."""
        self._validate_key(key)
        new_root, grew, inserted = self._insert_rec(self._root, bytes(key), bytes(value), allow_update=True)
        self._root = new_root
        if grew:
            self._height += 1
        if inserted:
            self._count += 1

    def _update_rec(self, node: _Node, key: bytes, value: bytes) -> None:
        if isinstance(node, _Leaf):
            if node.key != key:
                raise KeyError(f"key {key.hex()} not found")
            node.value = value
            node.invalidate()
            return
        if key < node.key:
            self._update_rec(node.left, key, value)
        else:
            self._update_rec(node.right, key, value)
        node.invalidate()

    def _insert_rec(
        self,
        node: _Node,
        key: bytes,
        value: bytes,
        *,
        allow_update: bool,
    ) -> tuple[_Node, bool, bool]:
        if isinstance(node, _Leaf):
            if node.key == key:
                if not allow_update:
                    raise KeyError(f"key {key.hex()} already exists")
                node.value = value
                node.invalidate()
                return node, False, False
            # Scorex linked-leaf invariant: key > node.key and key < node.next_key
            old_next = node.next_key
            node.next_key = key
            node.invalidate()
            new_leaf = _Leaf(key=key, value=value, next_key=old_next)
            return _Internal(key=key, left=node, right=new_leaf, balance=0), True, True

        # Internal node
        if key < node.key:
            new_left, grew, inserted = self._insert_rec(node.left, key, value, allow_update=allow_update)
            node.left = new_left
            node.invalidate()
            if not grew:
                return node, False, inserted
            if node.balance == 1:
                node.balance = 0
                return node, False, inserted
            if node.balance == 0:
                node.balance = -1
                return node, True, inserted
            # balance == -1 and left grew -> rebalance left (matches Scorex BatchAVLProver)
            assert isinstance(node.left, _Internal)
            left = node.left
            if left.balance <= 0:
                # Single right rotation
                node.left = left.right
                left.right = node
                if left.balance == 0:
                    node.balance = -1
                    left.balance = 1
                    node.invalidate()
                    left.invalidate()
                    return left, True, inserted
                node.balance = 0
                left.balance = 0
                node.invalidate()
                left.invalidate()
                return left, False, inserted
            # Double rotation (left-right)
            assert isinstance(left.right, _Internal)
            lr = left.right
            left.right = lr.left
            node.left = lr.right
            lr.left = left
            lr.right = node
            if lr.balance == -1:
                left.balance = 0
                node.balance = 1
            elif lr.balance == 1:
                left.balance = -1
                node.balance = 0
            else:
                left.balance = 0
                node.balance = 0
            lr.balance = 0
            left.invalidate()
            node.invalidate()
            lr.invalidate()
            return lr, False, inserted
        else:
            new_right, grew, inserted = self._insert_rec(node.right, key, value, allow_update=allow_update)
            node.right = new_right
            node.invalidate()
            if not grew:
                return node, False, inserted
            if node.balance == -1:
                node.balance = 0
                return node, False, inserted
            if node.balance == 0:
                node.balance = 1
                return node, True, inserted
            # balance == +1 and right grew -> rebalance right
            assert isinstance(node.right, _Internal)
            right = node.right
            if right.balance >= 0:
                # Single left rotation
                node.right = right.left
                right.left = node
                if right.balance == 0:
                    node.balance = 1
                    right.balance = -1
                    node.invalidate()
                    right.invalidate()
                    return right, True, inserted
                node.balance = 0
                right.balance = 0
                node.invalidate()
                right.invalidate()
                return right, False, inserted
            # Double rotation (right-left)
            assert isinstance(right.left, _Internal)
            rl = right.left
            node.right = rl.left
            right.left = rl.right
            rl.left = node
            rl.right = right
            if rl.balance == 1:
                node.balance = -1
                right.balance = 0
            elif rl.balance == -1:
                node.balance = 0
                right.balance = 1
            else:
                node.balance = 0
                right.balance = 0
            rl.balance = 0
            node.invalidate()
            right.invalidate()
            rl.invalidate()
            return rl, False, inserted

    def items(self) -> list[tuple[bytes, bytes]]:
        """Return all real (non-sentinel) entries in ascending lexicographic key order."""
        out: list[tuple[bytes, bytes]] = []

        def _walk(n: _Node) -> None:
            if isinstance(n, _Leaf):
                if n.key != NEG_INF_KEY:
                    out.append((n.key, n.value))
            else:
                _walk(n.left)
                _walk(n.right)

        _walk(self._root)
        return out
