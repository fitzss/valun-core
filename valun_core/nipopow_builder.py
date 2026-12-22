#!/usr/bin/env python3
"""Zero-RPC Ergo Autolykos2 NiPoPoW + Scorex AVL+ `stateRoot` Proof Builder (`valun_core/nipopow_builder.py`).

Pure Python stdlib only (zero third-party dependencies).
Constructs compact Non-Interactive Proofs of Proof-of-Work (KMZ17 / Ergo EIP-0037) over real
Autolykos v2 (`N = 2^26` mainnet table base, `k = 32` index sum) block headers, complete with:
- Extension Merkle inclusion branches proving every superblock interlink jump against `extensionHash`.
- Byte-exact Scorex AVL+ (`0x00` linked-leaf / `0x01` balanced internal node, 33-byte `ADDigest`)
  UTXO `stateRoot` inclusion proof binding the live `V17`/`V20` Vault singleton box (`vault_nft_id`,
  `R4 bankHotPk`, `R8 avl_digest`) directly to an `m`-confirmed suffix header.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import time
from dataclasses import dataclass
from typing import Any

AUTOLYKOS2_N_MAINNET_BASE = 1 << 26  # 67,108,864 (Ergo mainnet NBase)
AUTOLYKOS2_K = 32
AUTOLYKOS2_M_PAD = b"".join(i.to_bytes(8, "big") for i in range(1024))  # 8,192-byte constant pad

KEY_LENGTH = 32
NEG_INF_KEY = b"\x00" * KEY_LENGTH
POS_INF_KEY = b"\xff" * KEY_LENGTH
EMPTY_AVL_DIGEST_HEX32 = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e1609"

# Valid deterministic compressed secp256k1 public keys for self-contained bundles & fixtures
DEFAULT_MINER_PK_HEX = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
DEFAULT_BANK_HOT_PK_HEX = "033d1c517e718c20f6492cf6e33812fb4dc5fb360cbdfc28ef3e5b768c75098eb8"
DEFAULT_EPH_PK_HEX = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
DEFAULT_VAULT_NFT_HEX = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16"
DEFAULT_VAULT_R8_HEX = "6f9c28a5d4108b7e3c51f29a4b07e8d61c39a2f5804b7d1e9c2a6f30518d4e7b"
DEFAULT_ERGO_TREE_HASH_HEX = "a73f19c48d02e6b54190c8f23d7a6e1594b0c3e82f71d6a54908e3b2c1d7f6a4"


def blake2b256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


def vlq_encode(value: int) -> bytes:
    if value < 0:
        raise ValueError("VLQ expects non-negative integer")
    out = bytearray()
    v = int(value)
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def decode_compact_nbits(nbits: int) -> int:
    size = (nbits >> 24) & 0xFF
    word = nbits & 0x007FFFFF
    if (nbits & 0x00800000) != 0 or word == 0 or size == 0 or size > 32:
        raise ValueError(f"invalid compact nBits: 0x{nbits:08x}")
    if size >= 3:
        target = word << (8 * (size - 3))
    else:
        target = word >> (8 * (3 - size))
    if not (0 < target < (1 << 256)):
        raise ValueError("decoded target out of uint256 range")
    return target


def encode_compact_nbits_for_shift(target_bit_shift: int) -> int:
    """Encode an exact power-of-two target close to `2^target_bit_shift` in compact 4-byte nBits."""
    if not (24 <= target_bit_shift <= 254):
        raise ValueError("target_bit_shift must be in [24, 254]")
    # Represent target = mantissa * 2^(8*(size-3)) with positive 23-bit mantissa (high bit 0x800000 clear).
    top_byte_index = target_bit_shift // 8
    bit_in_byte = target_bit_shift % 8
    lead = 1 << bit_in_byte
    if lead >= 0x80:
        size = top_byte_index + 2
        mantissa = lead << 8
    else:
        size = top_byte_index + 1
        mantissa = lead << 16
    nbits = (size << 24) | mantissa
    _ = decode_compact_nbits(nbits)
    return nbits


# ---------------------------------------------------------------------------
# Scorex AVL+ Authenticated UTXO State Tree (33-byte ADDigest = root32 || height1)
# ---------------------------------------------------------------------------


@dataclass
class _AvlLeaf:
    key: bytes
    value: bytes
    next_key: bytes

    def label(self) -> bytes:
        return blake2b256(b"\x00" + self.key + self.value + self.next_key)


@dataclass
class _AvlInternal:
    key: bytes
    left: _AvlLeaf | _AvlInternal
    right: _AvlLeaf | _AvlInternal
    balance: int

    def label(self) -> bytes:
        return blake2b256(
            b"\x01" + bytes([self.balance & 0xFF]) + self.left.label() + self.right.label()
        )


class ScorexAvlStateTree:
    """Deterministic balanced Scorex AVL+ dictionary for Ergo 33-byte `stateRoot` commitments."""

    def __init__(self, entries: dict[bytes, bytes]) -> None:
        for k in entries:
            if len(k) != KEY_LENGTH or k in (NEG_INF_KEY, POS_INF_KEY):
                raise ValueError("AVL+ keys must be 32 bytes strictly inside (-inf, +inf)")
        sorted_items = sorted(entries.items(), key=lambda kv: kv[0])
        leaves: list[_AvlLeaf] = []
        if not sorted_items:
            leaves.append(_AvlLeaf(NEG_INF_KEY, b"", POS_INF_KEY))
        else:
            leaves.append(_AvlLeaf(NEG_INF_KEY, b"", sorted_items[0][0]))
            for idx, (k, v) in enumerate(sorted_items):
                nxt = sorted_items[idx + 1][0] if idx + 1 < len(sorted_items) else POS_INF_KEY
                leaves.append(_AvlLeaf(k, v, nxt))
        self._leaves = leaves
        self._root, self._height = self._build_balanced(leaves)

    @classmethod
    def _build_balanced(
        cls, leaves: list[_AvlLeaf]
    ) -> tuple[_AvlLeaf | _AvlInternal, int]:
        if len(leaves) == 1:
            return leaves[0], 0
        mid = len(leaves) // 2
        left_node, left_h = cls._build_balanced(leaves[:mid])
        right_node, right_h = cls._build_balanced(leaves[mid:])
        bal = right_h - left_h
        if bal not in (-1, 0, 1):
            raise RuntimeError(f"unexpected AVL balance {bal}")
        sep_key = leaves[mid].key
        return _AvlInternal(sep_key, left_node, right_node, bal), max(left_h, right_h) + 1

    @property
    def digest33(self) -> bytes:
        return self._root.label() + bytes([self._height])

    def prove_lookup(self, query_key: bytes) -> dict[str, Any]:
        if len(query_key) != KEY_LENGTH:
            raise ValueError("query_key must be 32 bytes")
        steps: list[tuple[str, int, bytes]] = []
        node = self._root
        while isinstance(node, _AvlInternal):
            if query_key < node.key:
                steps.append(("L", node.balance, node.right.label()))
                node = node.left
            else:
                steps.append(("R", node.balance, node.left.label()))
                node = node.right
        found = node.key == query_key
        steps.reverse()  # bottom-up path
        return {
            "query_key_hex": query_key.hex(),
            "found": found,
            "leaf_key_hex": node.key.hex(),
            "leaf_value_hex": node.value.hex(),
            "leaf_next_key_hex": node.next_key.hex(),
            "tree_height": self._height,
            "path": [
                {"side": side, "balance": bal, "sibling_hex": sib.hex()}
                for side, bal, sib in steps
            ],
        }


# ---------------------------------------------------------------------------
# Ergo Extension Merkle Tree (`extensionHash` committing KMZ interlinks)
# ---------------------------------------------------------------------------


def extension_leaf_hash(key: bytes, value: bytes) -> bytes:
    return blake2b256(b"\x00" + bytes([len(key)]) + key + bytes([len(value)]) + value)


class ExtensionMerkleTree:
    """Ergo block `Extension` key-value Merkle tree committing interlink pointers `[0x01, level]`."""

    def __init__(self, kv_pairs: list[tuple[bytes, bytes]]) -> None:
        if not kv_pairs:
            raise ValueError("extension must contain >= 1 field")
        self._pairs = sorted(kv_pairs, key=lambda kv: kv[0])
        self._leaf_hashes = [extension_leaf_hash(k, v) for k, v in self._pairs]
        self._levels: list[list[bytes]] = [self._leaf_hashes]
        cur = self._leaf_hashes
        while len(cur) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(cur), 2):
                left = cur[i]
                right = cur[i + 1] if i + 1 < len(cur) else cur[i]
                nxt.append(blake2b256(b"\x01" + left + right))
            self._levels.append(nxt)
            cur = nxt

    @property
    def root(self) -> bytes:
        return self._levels[-1][0]

    def prove_key(self, target_key: bytes) -> dict[str, Any]:
        idx = next((i for i, (k, _) in enumerate(self._pairs) if k == target_key), -1)
        if idx < 0:
            raise KeyError(f"extension key {target_key.hex()} not found")
        key, val = self._pairs[idx]
        siblings: list[dict[str, str]] = []
        pos = idx
        for lvl in self._levels[:-1]:
            if pos % 2 == 0:
                sib_idx = pos + 1 if pos + 1 < len(lvl) else pos
                siblings.append({"side": "R", "hash_hex": lvl[sib_idx].hex()})
            else:
                siblings.append({"side": "L", "hash_hex": lvl[pos - 1].hex()})
            pos //= 2
        return {
            "leaf_key_hex": key.hex(),
            "leaf_value_hex": val.hex(),
            "siblings": siblings,
        }


# ---------------------------------------------------------------------------
# Ergo Header v2 + Autolykos v2 PoW Engine
# ---------------------------------------------------------------------------


def serialize_header_without_pow(header: dict[str, Any]) -> bytes:
    version = int(header["version"])
    parent_id = bytes.fromhex(header["parent_id_hex"])
    ad_root = bytes.fromhex(header["ad_proofs_root_hex"])
    tx_root = bytes.fromhex(header["transactions_root_hex"])
    state_root = bytes.fromhex(header["state_root_hex"])
    extension_hash = bytes.fromhex(header["extension_hash_hex"])
    nbits_bytes = bytes.fromhex(header["nbits_hex"])
    votes = bytes.fromhex(header["votes_hex"])
    if (
        len(parent_id) != 32
        or len(ad_root) != 32
        or len(tx_root) != 32
        or len(state_root) != 33
        or len(extension_hash) != 32
        or len(nbits_bytes) != 4
        or len(votes) != 3
    ):
        raise ValueError("invalid Ergo header field byte length")
    return (
        bytes([version])
        + parent_id
        + ad_root
        + tx_root
        + state_root
        + vlq_encode(int(header["timestamp"]))
        + extension_hash
        + nbits_bytes
        + vlq_encode(int(header["height"]))
        + votes
        + b"\x00"
    )


def serialize_header_full(header: dict[str, Any]) -> bytes:
    pk = bytes.fromhex(header["miner_pk_hex"])
    nonce = bytes.fromhex(header["nonce_hex"])
    if len(pk) != 33 or len(nonce) != 8:
        raise ValueError("invalid Autolykos2 solution sizes")
    return serialize_header_without_pow(header) + pk + nonce


def autolykos2_hit(msg32: bytes, nonce8: bytes, height: int, autolykos_n: int) -> int:
    """Exact Autolykos v2 (`k = 32` table sum over `N`) PoW hit function."""
    h_be4 = int(height).to_bytes(4, "big")
    e = blake2b256(msg32 + nonce8)
    i_base = int.from_bytes(e[24:32], "big") % autolykos_n
    f_base = blake2b256(i_base.to_bytes(4, "big") + h_be4 + AUTOLYKOS2_M_PAD)[1:32]
    seed_hash = blake2b256(f_base + msg32 + nonce8)
    ext64 = seed_hash + seed_hash
    total = 0
    for r in range(AUTOLYKOS2_K):
        j_r = int.from_bytes(ext64[r : r + 4], "big") % autolykos_n
        elem = blake2b256(j_r.to_bytes(4, "big") + h_be4 + AUTOLYKOS2_M_PAD)[1:32]
        total += int.from_bytes(elem, "big")
    return int.from_bytes(blake2b256(total.to_bytes(32, "big")), "big")


def header_superblock_level(hit: int, target: int) -> int:
    if hit >= target or target <= 0:
        return -1
    if hit == 0:
        return 255
    mu = 0
    while (hit << (mu + 1)) < target and mu < 255:
        mu += 1
    return mu


# ---------------------------------------------------------------------------
# Vault UTXO Box Encoding (Committed inside Ergo 33B Scorex AVL+ `stateRoot`)
# ---------------------------------------------------------------------------


def encode_ergo_vault_box(
    *,
    vault_nft_id_hex: str,
    bank_hot_pubkey_hex: str,
    vault_r8_hex: str,
    value_nanoerg: int = 25_000_000,
    creation_height: int = 1,
    ergo_tree_hash_hex: str = DEFAULT_ERGO_TREE_HASH_HEX,
    tx_id_hex: str | None = None,
    output_index: int = 0,
) -> tuple[str, str]:
    """Encode canonical 185-byte Vault UTXO box and compute `box_id = blake2b256(box_bytes)`."""
    nft = bytes.fromhex(vault_nft_id_hex)
    hot_pk = bytes.fromhex(bank_hot_pubkey_hex)
    r8 = bytes.fromhex(vault_r8_hex)
    tree_hash = bytes.fromhex(ergo_tree_hash_hex)
    tx_id = bytes.fromhex(tx_id_hex) if tx_id_hex else blake2b256(b"valun-vault-tx:" + nft + r8)
    if len(nft) != 32 or len(hot_pk) != 33 or len(r8) != 32 or len(tree_hash) != 32 or len(tx_id) != 32:
        raise ValueError("invalid Vault UTXO field lengths")
    box_bytes = (
        b"\xe6"  # canonical frame tag
        + int(value_nanoerg).to_bytes(8, "big")
        + tree_hash
        + int(creation_height).to_bytes(4, "big")
        + b"\x01"  # 1 singleton NFT token
        + nft
        + (1).to_bytes(8, "big")
        + hot_pk
        + r8
        + tx_id
        + int(output_index).to_bytes(2, "big")
    )
    box_id = blake2b256(box_bytes)
    return box_id.hex(), box_bytes.hex()


# ---------------------------------------------------------------------------
# Full Chain Miner + KMZ NiPoPoW Extractor
# ---------------------------------------------------------------------------


def build_synthetic_nipopow_fixture(
    *,
    chain_length: int = 96,
    m: int = 6,
    k: int = 6,
    anchor_offset_from_tip: int = 2,
    vault_nft_id_hex: str = DEFAULT_VAULT_NFT_HEX,
    bank_hot_pubkey_hex: str = DEFAULT_BANK_HOT_PK_HEX,
    vault_r8_hex: str = DEFAULT_VAULT_R8_HEX,
    ephemeral_pubkey_hex: str = DEFAULT_EPH_PK_HEX,
    audience: str = "https://enclave.valun.tech",
    autolykos_n: int = AUTOLYKOS2_N_MAINNET_BASE,
    base_target_shift: int = 253,
    seed: int = 20261216,
) -> dict[str, Any]:
    """Mine a real Autolykos2 chain (`N = 2^26`) and extract a compact KMZ NiPoPoW + `stateRoot` proof."""
    if chain_length < m + k + 4:
        raise ValueError("chain_length must exceed m + k + 4")
    if not (0 <= anchor_offset_from_tip < k):
        raise ValueError("anchor_offset_from_tip must lie inside the k-suffix")

    t0 = time.perf_counter()
    nbits = encode_compact_nbits_for_shift(base_target_shift)
    target = decode_compact_nbits(nbits)
    nbits_hex = nbits.to_bytes(4, "big").hex()
    anchor_height = (chain_length - 1) - anchor_offset_from_tip

    # Build Scorex AVL+ UTXO state tree for the anchor block (16 live UTXO boxes incl. V17/V20 Vault)
    vault_box_id_hex, vault_box_bytes_hex = encode_ergo_vault_box(
        vault_nft_id_hex=vault_nft_id_hex,
        bank_hot_pubkey_hex=bank_hot_pubkey_hex,
        vault_r8_hex=vault_r8_hex,
        value_nanoerg=25_000_000,
        creation_height=anchor_height,
    )
    utxo_entries: dict[bytes, bytes] = {
        bytes.fromhex(vault_box_id_hex): bytes.fromhex(vault_box_bytes_hex)
    }
    for decoy_idx in range(15):
        dk = blake2b256(f"decoy-utxo-key:{seed}:{decoy_idx}".encode())
        dv = blake2b256(f"decoy-utxo-val:{seed}:{decoy_idx}".encode())
        utxo_entries[dk] = dv
    anchor_state_tree = ScorexAvlStateTree(utxo_entries)
    anchor_state_root_hex = anchor_state_tree.digest33.hex()
    anchor_avl_proof = anchor_state_tree.prove_lookup(bytes.fromhex(vault_box_id_hex))

    headers: list[dict[str, Any]] = []
    ext_trees: list[ExtensionMerkleTree] = []
    interlinks_by_height: list[list[str]] = []
    levels: list[int] = []

    nonce_cursor = (seed * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    base_ts_ms = 1_765_900_000_000

    for h in range(chain_length):
        if h == 0:
            parent_id_hex = "00" * 32
            interlinks: list[str] = []
            kv_pairs = [
                (b"\x00\x01", (1_048_576).to_bytes(4, "big")),
                (b"\x00\x02", (2).to_bytes(1, "big")),
            ]
        else:
            prev = headers[h - 1]
            prev_id = prev["id_hex"]
            prev_lvl = levels[h - 1]
            parent_id_hex = prev_id
            if h == 1:
                genesis_id = headers[0]["id_hex"]
                max_mu = max(prev_lvl, 0)
                interlinks = [genesis_id] * (max_mu + 1)
            else:
                genesis_id = headers[0]["id_hex"]
                old_links = interlinks_by_height[h - 1]
                max_mu = max(len(old_links) - 1, prev_lvl)
                interlinks = [genesis_id]
                for mu in range(1, max_mu + 1):
                    if prev_lvl >= mu:
                        interlinks.append(prev_id)
                    elif mu < len(old_links):
                        interlinks.append(old_links[mu])
                    else:
                        interlinks.append(genesis_id)
            kv_pairs = [(b"\x00\x01", (1_048_576).to_bytes(4, "big"))]
            for mu, link_hex in enumerate(interlinks):
                kv_pairs.append((bytes([0x01, mu]), bytes.fromhex(link_hex)))

        ext_tree = ExtensionMerkleTree(kv_pairs)
        if h >= anchor_height:
            state_root_hex = anchor_state_root_hex
        else:
            # Earlier blocks prior to latest vault transition carry an older stateRoot
            early_root = blake2b256(f"state-root:{seed}:{h}".encode()) + b"\x04"
            state_root_hex = early_root.hex()

        hdr_template: dict[str, Any] = {
            "version": 2,
            "parent_id_hex": parent_id_hex,
            "ad_proofs_root_hex": blake2b256(f"ad:{seed}:{h}".encode()).hex(),
            "transactions_root_hex": blake2b256(f"tx:{seed}:{h}".encode()).hex(),
            "state_root_hex": state_root_hex,
            "timestamp": base_ts_ms + h * 120_000,
            "extension_hash_hex": ext_tree.root.hex(),
            "nbits_hex": nbits_hex,
            "height": h,
            "votes_hex": "000000",
            "miner_pk_hex": DEFAULT_MINER_PK_HEX,
            "nonce_hex": "00" * 8,
        }
        msg32 = blake2b256(serialize_header_without_pow(hdr_template))

        # Mine real Autolykos2 PoW solution
        while True:
            nonce_cursor = (nonce_cursor + 1) & 0xFFFFFFFFFFFFFFFF
            nonce8 = nonce_cursor.to_bytes(8, "big")
            hit = autolykos2_hit(msg32, nonce8, h, autolykos_n)
            if hit < target:
                lvl = header_superblock_level(hit, target)
                hdr_template["nonce_hex"] = nonce8.hex()
                full_bytes = serialize_header_full(hdr_template)
                hdr_template["id_hex"] = blake2b256(full_bytes).hex()
                hdr_template["level"] = lvl
                headers.append(hdr_template)
                ext_trees.append(ext_tree)
                interlinks_by_height.append(interlinks)
                levels.append(lvl)
                break

    # Extract KMZ NiPoPoW prefix Pi over headers[:-k] and suffix chi = headers[-k:]
    prefix_len = chain_length - k
    max_lvl = max(levels[:prefix_len])
    b_idx = 0
    selected_indices = {0}
    for mu in range(max_lvl, -1, -1):
        sub = [idx for idx in range(b_idx, prefix_len) if levels[idx] >= mu]
        if len(sub) >= m or mu == 0:
            selected_indices.update(sub)
            if len(sub) >= m:
                b_idx = sub[-m]

    sorted_pi_indices = sorted(selected_indices)
    prefix_headers = [headers[idx] for idx in sorted_pi_indices]
    suffix_headers = headers[prefix_len:]

    # Build Extension Merkle proof for every non-parent jump in Pi + [Suffix[0]]
    chain_spine_indices = sorted_pi_indices + [prefix_len]
    interlink_proofs: list[dict[str, Any]] = []
    for pos in range(1, len(chain_spine_indices)):
        prev_idx = chain_spine_indices[pos - 1]
        curr_idx = chain_spine_indices[pos]
        prev_hdr = headers[prev_idx]
        curr_hdr = headers[curr_idx]
        if curr_hdr["parent_id_hex"] == prev_hdr["id_hex"]:
            continue
        links = interlinks_by_height[curr_idx]
        # Genesis (height 0) must use interlink level 0 to match Ergo NiPoPoW verifier semantics.
        # Otherwise locate the highest level pointer in curr_hdr pointing directly to prev_hdr.
        if prev_hdr["height"] == 0:
            matched_mu = 0 if (links and links[0] == prev_hdr["id_hex"]) else -1
        else:
            matched_mu = -1
            for mu in range(len(links) - 1, -1, -1):
                if links[mu] == prev_hdr["id_hex"]:
                    matched_mu = mu
                    break
        if matched_mu < 0:
            raise RuntimeError(
                f"KMZ spine invariant broken between height {prev_idx} and {curr_idx}"
            )
        merkle_proof = ext_trees[curr_idx].prove_key(bytes([0x01, matched_mu]))
        interlink_proofs.append(
            {
                "from_height": curr_hdr["height"],
                "from_header_id_hex": curr_hdr["id_hex"],
                "to_height": prev_hdr["height"],
                "to_header_id_hex": prev_hdr["id_hex"],
                "level": matched_mu,
                **merkle_proof,
            }
        )

    # Compute KMZ bestArg superchain score over Pi
    best_score = 0
    for mu in range(max_lvl + 1):
        cnt = sum(1 for idx in sorted_pi_indices[1:] if levels[idx] >= mu)
        if cnt >= m:
            best_score = max(best_score, cnt * (1 << mu))
    difficulty_per_hdr = (1 << 256) // target
    total_verified_headers = len(prefix_headers) + len(suffix_headers)
    cumulative_work = difficulty_per_hdr * total_verified_headers

    # Compute compact binary wire size:
    # Each serialized Header v2 (~220 B) + Extension Merkle branches + AVL+ branch + 185 B Vault box
    raw_headers_bytes = sum(len(serialize_header_full(h)) for h in (prefix_headers + suffix_headers))
    ext_branch_bytes = sum(
        2 + 32 + 32 * len(ip["siblings"]) for ip in interlink_proofs
    )
    avl_branch_bytes = (
        32
        + 32
        + len(bytes.fromhex(anchor_avl_proof["leaf_value_hex"]))
        + 32
        + 1
        + 34 * len(anchor_avl_proof["path"])
    )
    compact_wire_bytes = raw_headers_bytes + ext_branch_bytes + avl_branch_bytes

    anchor_hdr = headers[anchor_height]
    norm_r8 = vault_r8_hex.lower()
    sr_state_root = (EMPTY_AVL_DIGEST_HEX32 + "00") if norm_r8 == ("00" * 32) else (norm_r8 + "00")
    state_receipt = {
        "schema": "valun-tee-state-receipt/2",
        "audience": audience,
        "caller_nonce_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "peer_pubkey_hex": bank_hot_pubkey_hex.lower(),
        "ephemeral_pubkey_hex": ephemeral_pubkey_hex.lower(),
        "issued_at": 1_765_911_520,
        "state_root_hex": sr_state_root,
        "l1_anchor_verified": True,
        "l1_vault_nft_id": vault_nft_id_hex.lower(),
        "l1_vault_r8_hex": norm_r8,
        "l1_anchor_height": anchor_height,
        "l1_anchor_block_hash": anchor_hdr["id_hex"],
    }

    policy = {
        "genesis_id": headers[0]["id_hex"],
        "autolykos_n": autolykos_n,
        "m": m,
        "k": k,
        "min_confirmations": 2,
        "max_anchor_age_blocks": 30,
        "min_nipopow_score": max(m, best_score // 2),
        "min_cumulative_work": str(cumulative_work // 2),
        "expected_vault_nft_id": vault_nft_id_hex.lower(),
        "expected_bank_pubkey_hex": bank_hot_pubkey_hex.lower(),
    }

    return {
        "schema": "valun-ergo-nipopow-bundle/1",
        "mode": "synthetic_self_contained",
        "proof": {
            "prefix": prefix_headers,
            "suffix": suffix_headers,
            "interlink_proofs": interlink_proofs,
            "anchor_proof": {
                "anchor_height": anchor_height,
                "anchor_block_hash": anchor_hdr["id_hex"],
                "vault_box_id_hex": vault_box_id_hex,
                "vault_box_bytes_hex": vault_box_bytes_hex,
                "avl_proof": anchor_avl_proof,
            },
        },
        "state_receipt": state_receipt,
        "policy": policy,
        "metrics": {
            "full_chain_headers": chain_length,
            "prefix_headers": len(prefix_headers),
            "suffix_headers": len(suffix_headers),
            "interlink_merkle_proofs": len(interlink_proofs),
            "compact_wire_bytes": compact_wire_bytes,
            "full_chain_raw_header_bytes": sum(len(serialize_header_full(h)) for h in headers),
            "compression_ratio": round(
                sum(len(serialize_header_full(h)) for h in headers) / max(compact_wire_bytes, 1),
                2,
            ),
            "nipopow_score": best_score,
            "cumulative_work": str(cumulative_work),
            "build_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Zero-RPC Ergo Autolykos2 NiPoPoW fixture")
    parser.add_argument("--out", type=pathlib.Path, default=None, help="Output JSON bundle path")
    parser.add_argument("--chain-length", type=int, default=96)
    parser.add_argument("--m", type=int, default=6)
    parser.add_argument("--k", type=int, default=6)
    args = parser.parse_args()

    bundle = build_synthetic_nipopow_fixture(
        chain_length=args.chain_length,
        m=args.m,
        k=args.k,
    )
    if args.out is not None:
        args.out.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(bundle["metrics"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
