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

try:
    from _blake2 import blake2b as _blake2b
except ImportError:  # pragma: no cover
    from hashlib import blake2b as _blake2b

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

KEY_LENGTH = 32
NEG_INF_KEY = b"\x00" * KEY_LENGTH
POS_INF_KEY = b"\xff" * KEY_LENGTH
SCOREX_EMPTY_DIGEST_HEX = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900"

_U8_BYTES: tuple[bytes, ...] = tuple(bytes((i,)) for i in range(256))
_BAL_PFX: tuple[bytes, bytes, bytes] = (b"\x01\xff", b"\x01\x00", b"\x01\x01")


def _normalize_key(key: bytes) -> bytes:
    if type(key) is bytes:
        if len(key) != KEY_LENGTH:
            raise ValueError(f"AVL key must be exactly {KEY_LENGTH} bytes")
        k = key
    elif isinstance(key, (bytes, bytearray)):
        if len(key) != KEY_LENGTH:
            raise ValueError(f"AVL key must be exactly {KEY_LENGTH} bytes")
        k = bytes(key)
    else:
        raise ValueError(f"AVL key must be exactly {KEY_LENGTH} bytes")
    if k == NEG_INF_KEY or k == POS_INF_KEY:
        raise ValueError("AVL key cannot equal sentinel 0x00*32 or 0xFF*32")
    return k


class _Leaf:
    __slots__ = ("key", "value", "next_key", "_label")

    def __init__(self, key: bytes, value: bytes, next_key: bytes, _label: bytes | None = None) -> None:
        self.key = key
        self.value = value
        self.next_key = next_key
        self._label = _label

    def invalidate(self) -> None:
        self._label = None

    def label(self) -> bytes:
        lbl = self._label
        if lbl is None:
            lbl = _blake2b(b"\x00" + self.key + self.value + self.next_key, digest_size=32).digest()
            self._label = lbl
        return lbl


class _Internal:
    __slots__ = ("key", "left", "right", "balance", "_label")

    def __init__(
        self,
        key: bytes,
        left: _Node,
        right: _Node,
        balance: int = 0,
        _label: bytes | None = None,
    ) -> None:
        self.key = key
        self.left = left
        self.right = right
        self.balance = balance
        self._label = _label

    def invalidate(self) -> None:
        self._label = None

    def label(self) -> bytes:
        lbl = self._label
        if lbl is None:
            ll = self.left._label
            if ll is None:
                ll = self.left.label()
            rl = self.right._label
            if rl is None:
                rl = self.right.label()
            lbl = _blake2b(_BAL_PFX[self.balance + 1] + ll + rl, digest_size=32).digest()
            self._label = lbl
        return lbl


_Node = _Leaf | _Internal


class AvlLookupProof:
    """Stateless verifiable inclusion or non-membership proof against a 33-byte Scorex AVL+ digest."""

    __slots__ = (
        "query_key",
        "found",
        "leaf_key",
        "leaf_value",
        "leaf_next_key",
        "path",
        "tree_height",
    )
    __match_args__ = (
        "query_key",
        "found",
        "leaf_key",
        "leaf_value",
        "leaf_next_key",
        "path",
        "tree_height",
    )

    query_key: bytes
    found: bool
    leaf_key: bytes
    leaf_value: bytes
    leaf_next_key: bytes
    path: tuple[tuple[str, int, bytes], ...]
    tree_height: int

    def __init__(
        self,
        query_key: bytes,
        found: bool,
        leaf_key: bytes,
        leaf_value: bytes,
        leaf_next_key: bytes,
        path: tuple[tuple[str, int, bytes], ...],
        tree_height: int,
    ) -> None:
        object.__setattr__(self, "query_key", query_key)
        object.__setattr__(self, "found", found)
        object.__setattr__(self, "leaf_key", leaf_key)
        object.__setattr__(self, "leaf_value", leaf_value)
        object.__setattr__(self, "leaf_next_key", leaf_next_key)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "tree_height", tree_height)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(f"cannot assign to field {name!r}")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"cannot delete field {name!r}")

    def __eq__(self, other: object) -> bool:
        if type(other) is AvlLookupProof or isinstance(other, AvlLookupProof):
            return (
                self.query_key == other.query_key
                and self.found == other.found
                and self.leaf_key == other.leaf_key
                and self.leaf_value == other.leaf_value
                and self.leaf_next_key == other.leaf_next_key
                and self.path == other.path
                and self.tree_height == other.tree_height
            )
        return NotImplemented

    def __hash__(self) -> int:
        return hash(
            (
                self.query_key,
                self.found,
                self.leaf_key,
                self.leaf_value,
                self.leaf_next_key,
                self.path,
                self.tree_height,
            )
        )

    def __repr__(self) -> str:
        return (
            f"AvlLookupProof(query_key={self.query_key!r}, found={self.found!r}, "
            f"leaf_key={self.leaf_key!r}, leaf_value={self.leaf_value!r}, "
            f"leaf_next_key={self.leaf_next_key!r}, path={self.path!r}, "
            f"tree_height={self.tree_height!r})"
        )

    def __reduce__(self) -> tuple[Any, ...]:
        return (
            self.__class__,
            (
                self.query_key,
                self.found,
                self.leaf_key,
                self.leaf_value,
                self.leaf_next_key,
                self.path,
                self.tree_height,
            ),
        )

    def verify(self, expected_digest33: bytes) -> bool:
        """Verify proof against a 33-byte Scorex AVL+ digest (root_label || height)."""
        if len(expected_digest33) != 33 or len(self.query_key) != KEY_LENGTH:
            return False
        th = int(self.tree_height)
        if not (0 <= th < 256):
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
        cur = _blake2b(
            b"\x00" + self.leaf_key + self.leaf_value + self.leaf_next_key,
            digest_size=32,
        ).digest()
        for side, bal, sib in self.path:
            if bal not in (-1, 0, 1) or len(sib) != 32:
                return False
            pfx = _BAL_PFX[bal + 1]
            if side == "L":
                cur = _blake2b(pfx + cur + sib, digest_size=32).digest()
            elif side == "R":
                cur = _blake2b(pfx + sib + cur, digest_size=32).digest()
            else:
                return False
        return cur + _U8_BYTES[th] == expected_digest33


class ScorexAvlTree:
    """Authenticated AVL+ tree producing Ergo/Scorex byte-identical 33-byte root digests."""

    __slots__ = ("_root", "_height", "_count", "_leaves")

    def __init__(self) -> None:
        self._root: _Node = _Leaf(key=NEG_INF_KEY, value=b"", next_key=POS_INF_KEY)
        self._height: int = 0
        self._count: int = 0
        self._leaves: dict[bytes, _Leaf] = {}

    @property
    def height(self) -> int:
        return self._height

    def __len__(self) -> int:
        return self._count

    def digest(self) -> bytes:
        """Return 33-byte Scorex AVL+ root digest (32B root label || 1B height)."""
        return self._root.label() + _U8_BYTES[self._height & 0xFF]

    def digest_hex(self) -> str:
        return self.digest().hex()

    def _validate_key(self, key: bytes) -> None:
        _normalize_key(key)

    def get(self, key: bytes) -> bytes | None:
        k = _normalize_key(key)
        leaf = self._leaves.get(k)
        return leaf.value if leaf is not None else None

    def lookup_with_proof(self, key: bytes) -> AvlLookupProof:
        """Return a stateless inclusion or non-membership proof verifiable against `digest()`."""
        k = _normalize_key(key)
        steps: list[tuple[str, int, bytes]] = []
        steps_append = steps.append
        node = self._root
        while type(node) is _Internal:
            if k < node.key:
                sib = node.right
                lbl = sib._label
                if lbl is None:
                    lbl = sib.label()
                steps_append(("L", node.balance, lbl))
                node = node.left
            else:
                sib = node.left
                lbl = sib._label
                if lbl is None:
                    lbl = sib.label()
                steps_append(("R", node.balance, lbl))
                node = node.right
        steps.reverse()
        assert type(node) is _Leaf
        proof = object.__new__(AvlLookupProof)
        object.__setattr__(proof, "query_key", k)
        object.__setattr__(proof, "found", node.key == k)
        object.__setattr__(proof, "leaf_key", node.key)
        object.__setattr__(proof, "leaf_value", node.value)
        object.__setattr__(proof, "leaf_next_key", node.next_key)
        object.__setattr__(proof, "path", tuple(steps))
        object.__setattr__(proof, "tree_height", self._height)
        return proof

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

    def _invalidate_path_to(self, k: bytes) -> None:
        node = self._root
        while type(node) is _Internal:
            node._label = None
            node = node.left if k < node.key else node.right
        node._label = None

    def insert(self, key: bytes, value: bytes) -> None:
        """Insert a new key -> value; raises KeyError if key already exists."""
        k = _normalize_key(key)
        if k in self._leaves:
            raise KeyError(f"key {k.hex()} already exists")
        v = value if type(value) is bytes else bytes(value)
        new_root, grew = self._insert_new_rec(self._root, k, v)
        self._root = new_root
        if grew:
            self._height += 1
        self._count += 1

    def update(self, key: bytes, value: bytes) -> None:
        """Update an existing key -> value; raises KeyError if key does not exist."""
        k = _normalize_key(key)
        leaf = self._leaves.get(k)
        if leaf is None:
            raise KeyError(f"key {k.hex()} not found")
        leaf.value = value if type(value) is bytes else bytes(value)
        self._invalidate_path_to(k)

    def insert_or_update(self, key: bytes, value: bytes) -> None:
        """JVM/Basis-compatible insert-or-update semantics."""
        k = _normalize_key(key)
        v = value if type(value) is bytes else bytes(value)
        leaf = self._leaves.get(k)
        if leaf is not None:
            leaf.value = v
            self._invalidate_path_to(k)
            return
        new_root, grew = self._insert_new_rec(self._root, k, v)
        self._root = new_root
        if grew:
            self._height += 1
        self._count += 1

    def _insert_new_rec(self, node: _Node, key: bytes, value: bytes) -> tuple[_Node, bool]:
        if type(node) is _Leaf:
            # Scorex linked-leaf invariant: key > node.key and key < node.next_key
            old_next = node.next_key
            node.next_key = key
            node._label = None
            new_leaf = _Leaf(key=key, value=value, next_key=old_next)
            self._leaves[key] = new_leaf
            return _Internal(key=key, left=node, right=new_leaf, balance=0), True

        assert type(node) is _Internal
        node._label = None
        if key < node.key:
            new_left, grew = self._insert_new_rec(node.left, key, value)
            node.left = new_left
            if not grew:
                return node, False
            bal = node.balance
            if bal == 1:
                node.balance = 0
                return node, False
            if bal == 0:
                node.balance = -1
                return node, True
            # balance == -1 and left grew -> rebalance left (matches Scorex BatchAVLProver)
            left = new_left
            assert type(left) is _Internal
            if left.balance <= 0:
                node.left = left.right
                left.right = node
                node._label = None
                left._label = None
                if left.balance == 0:
                    node.balance = -1
                    left.balance = 1
                    return left, True
                node.balance = 0
                left.balance = 0
                return left, False
            lr = left.right
            assert type(lr) is _Internal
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
            left._label = None
            node._label = None
            lr._label = None
            return lr, False

        new_right, grew = self._insert_new_rec(node.right, key, value)
        node.right = new_right
        if not grew:
            return node, False
        bal = node.balance
        if bal == -1:
            node.balance = 0
            return node, False
        if bal == 0:
            node.balance = 1
            return node, True
        # balance == +1 and right grew -> rebalance right
        right = new_right
        assert type(right) is _Internal
        if right.balance >= 0:
            node.right = right.left
            right.left = node
            node._label = None
            right._label = None
            if right.balance == 0:
                node.balance = 1
                right.balance = -1
                return right, True
            node.balance = 0
            right.balance = 0
            return right, False
        rl = right.left
        assert type(rl) is _Internal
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
        node._label = None
        right._label = None
        rl._label = None
        return rl, False

    def items(self) -> list[tuple[bytes, bytes]]:
        """Return all real (non-sentinel) entries in ascending lexicographic key order."""
        out: list[tuple[bytes, bytes]] = []
        out_append = out.append

        def _walk(n: _Node) -> None:
            if type(n) is _Leaf:
                if n.key != NEG_INF_KEY:
                    out_append((n.key, n.value))
            else:
                assert type(n) is _Internal
                _walk(n.left)
                _walk(n.right)

        _walk(self._root)
        return out
