"""Pure-Python Zero-Dependency Ergo 6.0.8 L1 Sigma Prover & Protocol-Bounded `bankHotPk` Signer.

Implements consensus-exact Ergo `sigmastate` v6 transaction serialization (`tx_bytes_to_sign`),
`FiatShamirTree` hashing (`LEAF_PREFIX = 0x01`, `INTERNAL_NODE_PREFIX = 0x00`, `ConjectureType::And = 0`,
`ErgoTreeHeader::v0(true)` segregated `SigmaProp`), and native L1 `spendingProof.proofBytes`:
  - `ProveDlog(pk)` -> 56-byte proof (`24B e || 32B z`)
  - `CAND(ProveDlog(pk_0), ..., ProveDlog(pk_{k-1}))` -> `(24 + 32*k)`-byte proof (`24B e || z_0 || ... || z_{k-1}`)
  - `ProveDHTuple(g, h, u, v)` -> 56-byte proof (`24B e || 32B z`)

Security Architecture (`ProtocolBoundedBankSigner`):
  - Strictly NON-CUSTODIAL two-key separation: ONLY ever uses `bankHotPk` (NEVER `ownerColdPk`).
  - Strictly WHITELISTED covenant actions only:
      1. V15 ZK Solvency Vault Action 0 (Blinded Underwrite -> pinned V15 Dark-Pool Bill + homomorphic R6 update)
      2. V15 ZK Solvency Vault Action 1 (Public ZK Solvency Attestation -> zero ERG outflow, `selfOut.value >= SELF.value`)
      3. V12 Autonomous Bank Vault Action 3 (Clearing Toll Deposit & Scorex AVL+ Anchor -> zero ERG outflow, `selfOut.value >= SELF.value + toll`)
  - Fails closed against arbitrary P2PK spends, cold-key admin actions (V15 Action 2 / V12 Action 4),
    or unauthorized output scripts.
"""

from __future__ import annotations

import hmac
from typing import Any, Sequence

from .cbor import blake2b256
from .ergo_mainnet import (
    ERGO_MINER_FEE_TREE_HEX,
    decode_sigma_coll_byte,
    decode_sigma_coll_long,
    decode_sigma_group_element,
)
from .ergo_tx import p2pk_ergo_tree_hex, sigma_byte, sigma_long, vlq_encode
from .schnorr import (
    G, N, P, _nonce_aux_rand, _point_add, _point_mul, decode_point, encode_point,
    hedged_nonce_scalar, validate_pubkey,
)
from .treasury import OWNER_TREASURY_PUBKEY_HEX
from .zk_privacy import H_POINT

SOUNDNESS_BYTES = 24  # 192-bit Fiat-Shamir challenge in Ergo sigmastate
INTERNAL_NODE_PREFIX = 0x00
LEAF_PREFIX = 0x01
CONJECTURE_AND = 0x00
CONJECTURE_OR = 0x01


class SigmaProverError(ValueError):
    """Raised when an Ergo L1 transaction fails protocol-bounded invariant checks or Sigma proving."""

    def __init__(self, message: str, error_code: str = "E_SIGMA_PROVER") -> None:
        super().__init__(message)
        self.error_code = error_code


# ---------------------------------------------------------------------------
# 1. Consensus-Exact Ergo Transaction Serialization (`bytesToSign` & `tx_id`)
# ---------------------------------------------------------------------------


def _normalize_registers(raw_regs: Any) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if isinstance(raw_regs, dict):
        for k, v in raw_regs.items():
            if isinstance(v, dict) and isinstance(v.get("serializedValue"), str):
                out[str(k)] = bytes.fromhex(v["serializedValue"])
            elif isinstance(v, str):
                out[str(k)] = bytes.fromhex(v)
    return out


def _serialize_context_extension(ext: dict[str, Any] | None) -> bytes:
    if not ext:
        return b"\x00"
    items: list[tuple[int, bytes]] = []
    for k, v in ext.items():
        var_id = int(k)
        if not (0 <= var_id <= 127):
            raise SigmaProverError(f"context extension var_id out of range: {var_id}", error_code="E_BAD_EXTENSION")
        raw = bytes.fromhex(v["serializedValue"] if isinstance(v, dict) else str(v))
        items.append((var_id, raw))
    items.sort(key=lambda pair: pair[0])
    buf = bytearray(vlq_encode(len(items)))
    for var_id, raw in items:
        buf.append(var_id)
        buf.extend(raw)
    return bytes(buf)


def tx_bytes_to_sign(tx: dict[str, Any]) -> bytes:
    """Serialize an unsigned (or signed) Ergo transaction into exact consensus `bytesToSign`.

    Matches `org.ergoplatform.ErgoLikeTransactionSerializer` / `sigma-rust` `Transaction::bytes_to_sign`:
      - Every input has `spendingProof.proofBytes = []` (length 0), preserving `ContextExtension`.
      - `distinctTokenIds` deduplicates output token IDs in first-appearance order.
      - Each output serializes `(value, raw ergoTree, creationHeight, indexed assets, R4..R9 registers)`.
    """
    inputs = tx.get("inputs") or []
    data_inputs = tx.get("dataInputs") or []
    outputs = tx.get("outputs") or []
    if not inputs or not outputs:
        raise SigmaProverError("transaction must contain at least 1 input and 1 output", error_code="E_EMPTY_TX")

    buf = bytearray()

    # 1. Inputs (with empty proofBytes + context extension)
    buf.extend(vlq_encode(len(inputs)))
    for inp in inputs:
        box_id = bytes.fromhex(str(inp["boxId"]))
        if len(box_id) != 32:
            raise SigmaProverError("input boxId must be 32 bytes", error_code="E_BAD_BOX_ID")
        buf.extend(box_id)
        # Empty proofBytes (length 0) during bytesToSign
        buf.extend(vlq_encode(0))
        ext = inp.get("extension")
        if ext is None and isinstance(inp.get("spendingProof"), dict):
            ext = inp["spendingProof"].get("extension")
        buf.extend(_serialize_context_extension(ext))

    # 2. Data inputs
    buf.extend(vlq_encode(len(data_inputs)))
    for di in data_inputs:
        did = bytes.fromhex(str(di["boxId"] if isinstance(di, dict) else di))
        if len(did) != 32:
            raise SigmaProverError("dataInput boxId must be 32 bytes", error_code="E_BAD_DATA_INPUT")
        buf.extend(did)

    # 3. Distinct token IDs across all outputs (preserving first-appearance order)
    distinct_tokens: list[bytes] = []
    token_index: dict[bytes, int] = {}
    for out in outputs:
        for asset in out.get("assets") or []:
            tid = bytes.fromhex(str(asset["tokenId"]))
            if len(tid) != 32:
                raise SigmaProverError("asset tokenId must be 32 bytes", error_code="E_BAD_TOKEN_ID")
            if tid not in token_index:
                token_index[tid] = len(distinct_tokens)
                distinct_tokens.append(tid)

    buf.extend(vlq_encode(len(distinct_tokens)))
    for tid in distinct_tokens:
        buf.extend(tid)

    # 4. Output candidates (`ErgoBoxCandidate::serialize_body_with_indexed_digests`)
    buf.extend(vlq_encode(len(outputs)))
    for out in outputs:
        val = int(out["value"])
        if val <= 0:
            raise SigmaProverError(f"output value must be positive, got {val}", error_code="E_BAD_OUTPUT_VALUE")
        ergo_tree = bytes.fromhex(str(out["ergoTree"]))
        height = int(out["creationHeight"])
        if height < 0:
            raise SigmaProverError("creationHeight must be non-negative", error_code="E_BAD_HEIGHT")

        buf.extend(vlq_encode(val))
        buf.extend(ergo_tree)
        buf.extend(vlq_encode(height))

        assets = out.get("assets") or []
        buf.extend(vlq_encode(len(assets)))
        for asset in assets:
            tid = bytes.fromhex(str(asset["tokenId"]))
            amt = int(asset["amount"])
            if amt <= 0:
                raise SigmaProverError(f"asset amount must be positive, got {amt}", error_code="E_BAD_TOKEN_AMT")
            buf.extend(vlq_encode(token_index[tid]))
            buf.extend(vlq_encode(amt))

        regs = _normalize_registers(out.get("additionalRegisters"))
        reg_keys = sorted(regs.keys(), key=lambda rk: int(rk[1:]))
        # Ergo requires contiguous registers starting at R4
        for idx, rk in enumerate(reg_keys):
            expected_key = f"R{4 + idx}"
            if rk != expected_key:
                raise SigmaProverError(
                    f"non-contiguous registers: expected {expected_key}, got {rk}",
                    error_code="E_NON_CONTIGUOUS_REGS",
                )
        buf.extend(vlq_encode(len(reg_keys)))
        for rk in reg_keys:
            buf.extend(regs[rk])

    return bytes(buf)


def compute_tx_id(tx: dict[str, Any]) -> str:
    """Compute exact 64-hex Ergo Mainnet transaction ID (`blake2b256(tx_bytes_to_sign(tx))`)."""
    return blake2b256(tx_bytes_to_sign(tx)).hex()


# ---------------------------------------------------------------------------
# 2. Exact Ergo `FiatShamirTree` & Sigma Proof Primitives
# ---------------------------------------------------------------------------


def _ergo_prop_prove_dlog(pubkey33: bytes) -> bytes:
    """Exact `ErgoTree(ErgoTreeHeader::v0(true), Const(SigmaProp(ProveDlog(pk))))` bytes (39B)."""
    validate_pubkey(pubkey33)
    return b"\x10\x01\x08\xcd" + pubkey33 + b"\x73\x00"


def _ergo_prop_prove_dht(g33: bytes, h33: bytes, u33: bytes, v33: bytes) -> bytes:
    """Exact `ErgoTree(ErgoTreeHeader::v0(true), Const(SigmaProp(ProveDHTuple(g,h,u,v))))` bytes (138B)."""
    for pt in (g33, h33, u33, v33):
        validate_pubkey(pt)
    return b"\x10\x01\x08\xce" + g33 + h33 + u33 + v33 + b"\x73\x00"


def _fs_leaf(prop_bytes: bytes, comm_bytes: bytes) -> bytes:
    return (
        bytes([LEAF_PREFIX])
        + len(prop_bytes).to_bytes(2, "big")
        + prop_bytes
        + len(comm_bytes).to_bytes(2, "big")
        + comm_bytes
    )


def _fs_cand(child_nodes: Sequence[bytes]) -> bytes:
    return (
        bytes([INTERNAL_NODE_PREFIX, CONJECTURE_AND])
        + len(child_nodes).to_bytes(2, "big")
        + b"".join(child_nodes)
    )


def _fs_cor(child_nodes: Sequence[bytes]) -> bytes:
    return (
        bytes([INTERNAL_NODE_PREFIX, CONJECTURE_OR])
        + len(child_nodes).to_bytes(2, "big")
        + b"".join(child_nodes)
    )


def _xor_bytes24(items: Sequence[bytes]) -> bytes:
    acc = bytearray(SOUNDNESS_BYTES)
    for item in items:
        for i in range(SOUNDNESS_BYTES):
            acc[i] ^= item[i]
    return bytes(acc)


def prove_dlog_sigma(secret_bytes32: bytes, message: bytes, *, aux_rand: bytes | None = None) -> bytes:
    """Produce a consensus-exact 56-byte Ergo L1 `ProveDlog` Sigma proof (`24B e || 32B z`)."""
    if len(secret_bytes32) != 32:
        raise SigmaProverError("secret_bytes32 must be 32 bytes", error_code="E_BAD_SECRET")
    x = int.from_bytes(secret_bytes32, "big")
    if not (1 <= x < N):
        raise SigmaProverError("secret scalar out of secp256k1 range", error_code="E_BAD_SECRET")

    pk33 = encode_point(_point_mul(x, G))
    message = bytes(message)
    r = hedged_nonce_scalar(
        x.to_bytes(32, "big"), pk33, message, domain=b"valun/ergo/dlog/1", aux_rand=aux_rand, salt=bytes(4)
    )
    a33 = encode_point(_point_mul(r, G))

    fs = _fs_leaf(_ergo_prop_prove_dlog(pk33), a33)
    e_bytes = blake2b256(fs + message)[:SOUNDNESS_BYTES]
    e = int.from_bytes(e_bytes, "big")
    z = (r + e * x) % N
    return e_bytes + z.to_bytes(32, "big")


def verify_dlog_sigma(pubkey33: bytes, message: bytes, proof56: bytes) -> bool:
    """Statelessly verify a 56-byte Ergo L1 `ProveDlog` Sigma proof."""
    try:
        validate_pubkey(pubkey33)
        if len(proof56) != SOUNDNESS_BYTES + 32:
            return False
        e_bytes, z_bytes = proof56[:SOUNDNESS_BYTES], proof56[SOUNDNESS_BYTES:]
        e = int.from_bytes(e_bytes, "big")
        z = int.from_bytes(z_bytes, "big")
        if z >= N:
            return False
        epk = _point_mul(e, decode_point(pubkey33))
        if epk is None:
            return False
        neg_epk = (epk[0], (-epk[1]) % P)
        a_pt = _point_add(_point_mul(z, G), neg_epk)
        if a_pt is None:
            return False
        a33 = encode_point(a_pt)
        fs = _fs_leaf(_ergo_prop_prove_dlog(pubkey33), a33)
        expected_e = blake2b256(fs + message)[:SOUNDNESS_BYTES]
        return hmac.compare_digest(expected_e, e_bytes)
    except Exception:
        return False


def prove_cand_dlog_sigma(
    secrets_bytes32: Sequence[bytes],
    message: bytes,
    *,
    aux_rand: bytes | None = None,
) -> bytes:
    """Produce a consensus-exact `(24 + 32*k)`-byte Ergo L1 `CAND(ProveDlog(pk_0), ...)` Sigma proof."""
    if len(secrets_bytes32) < 2:
        raise SigmaProverError("CAND requires at least 2 ProveDlog children", error_code="E_BAD_CAND")
    xs: list[int] = []
    pubkeys: list[bytes] = []
    rs: list[int] = []
    leaves: list[bytes] = []

    for idx, sb in enumerate(secrets_bytes32):
        if len(sb) != 32:
            raise SigmaProverError(f"secret[{idx}] must be 32 bytes", error_code="E_BAD_SECRET")
        x = int.from_bytes(sb, "big")
        if not (1 <= x < N):
            raise SigmaProverError(f"secret[{idx}] out of secp256k1 range", error_code="E_BAD_SECRET")
        xs.append(x)
        pubkeys.append(encode_point(_point_mul(x, G)))

    # A sibling change also changes the shared challenge, even at a fixed index.
    statement = blake2b256(b"".join(pubkeys))
    aux_rand = _nonce_aux_rand(aux_rand)
    message = bytes(message)
    for idx, (x, pk33) in enumerate(zip(xs, pubkeys)):
        r = hedged_nonce_scalar(
            x.to_bytes(32, "big"), pk33, message, domain=b"valun/ergo/cand/1",
            aux_rand=aux_rand, salt=statement + idx.to_bytes(4, "big"),
        )
        a33 = encode_point(_point_mul(r, G))
        rs.append(r)
        leaves.append(_fs_leaf(_ergo_prop_prove_dlog(pk33), a33))

    fs = _fs_cand(leaves)
    e_bytes = blake2b256(fs + message)[:SOUNDNESS_BYTES]
    e = int.from_bytes(e_bytes, "big")
    out = bytearray(e_bytes)
    for x, r in zip(xs, rs):
        z = (r + e * x) % N
        out.extend(z.to_bytes(32, "big"))
    return bytes(out)


def verify_cand_dlog_sigma(pubkeys33: Sequence[bytes], message: bytes, proof: bytes) -> bool:
    """Statelessly verify an Ergo L1 `CAND(ProveDlog(pk_0), ...)` Sigma proof."""
    try:
        k = len(pubkeys33)
        if k < 2 or len(proof) != SOUNDNESS_BYTES + 32 * k:
            return False
        e_bytes = proof[:SOUNDNESS_BYTES]
        e = int.from_bytes(e_bytes, "big")
        leaves: list[bytes] = []
        for idx, pk33 in enumerate(pubkeys33):
            validate_pubkey(pk33)
            z = int.from_bytes(proof[SOUNDNESS_BYTES + 32 * idx : SOUNDNESS_BYTES + 32 * (idx + 1)], "big")
            if z >= N:
                return False
            epk = _point_mul(e, decode_point(pk33))
            if epk is None:
                return False
            neg_epk = (epk[0], (-epk[1]) % P)
            a_pt = _point_add(_point_mul(z, G), neg_epk)
            if a_pt is None:
                return False
            leaves.append(_fs_leaf(_ergo_prop_prove_dlog(pk33), encode_point(a_pt)))
        fs = _fs_cand(leaves)
        expected_e = blake2b256(fs + message)[:SOUNDNESS_BYTES]
        return hmac.compare_digest(expected_e, e_bytes)
    except Exception:
        return False


def prove_dht_sigma(
    secret_bytes32: bytes,
    g33: bytes,
    h33: bytes,
    u33: bytes,
    v33: bytes,
    message: bytes,
    *,
    aux_rand: bytes | None = None,
) -> bytes:
    """Produce a consensus-exact 56-byte Ergo L1 `ProveDHTuple(g, h, u, v)` Sigma proof."""
    if len(secret_bytes32) != 32:
        raise SigmaProverError("secret_bytes32 must be 32 bytes", error_code="E_BAD_SECRET")
    x = int.from_bytes(secret_bytes32, "big")
    if not (1 <= x < N):
        raise SigmaProverError("secret scalar out of secp256k1 range", error_code="E_BAD_SECRET")
    g_pt, h_pt = decode_point(g33), decode_point(h33)
    if encode_point(_point_mul(x, g_pt)) != u33 or encode_point(_point_mul(x, h_pt)) != v33:
        raise SigmaProverError("DHT witness does not satisfy u=x*g and v=x*h", error_code="E_DHT_WITNESS_MISMATCH")
    prop = _ergo_prop_prove_dht(g33, h33, u33, v33)
    message = bytes(message)
    r = hedged_nonce_scalar(
        x.to_bytes(32, "big"), u33, message, domain=b"valun/ergo/dht/1",
        aux_rand=aux_rand, salt=blake2b256(prop) + bytes(4),
    )
    a33 = encode_point(_point_mul(r, g_pt))
    b33 = encode_point(_point_mul(r, h_pt))
    fs = _fs_leaf(prop, a33 + b33)
    e_bytes = blake2b256(fs + message)[:SOUNDNESS_BYTES]
    e = int.from_bytes(e_bytes, "big")
    z = (r + e * x) % N
    return e_bytes + z.to_bytes(32, "big")


def verify_dht_sigma(
    g33: bytes, h33: bytes, u33: bytes, v33: bytes, message: bytes, proof56: bytes
) -> bool:
    """Verify both commitments of an Ergo ProveDHTuple proof."""
    if not isinstance(proof56, (bytes, bytearray)) or len(proof56) != SOUNDNESS_BYTES + 32:
        return False
    e_bytes = proof56[:SOUNDNESS_BYTES]
    e = int.from_bytes(e_bytes, "big")
    z = int.from_bytes(proof56[SOUNDNESS_BYTES:], "big")
    if z >= N:
        return False
    try:
        prop = _ergo_prop_prove_dht(g33, h33, u33, v33)
        a = _point_add(_point_mul(z, decode_point(g33)), _point_mul(-e, decode_point(u33)))
        b = _point_add(_point_mul(z, decode_point(h33)), _point_mul(-e, decode_point(v33)))
        fs = _fs_leaf(prop, encode_point(a) + encode_point(b))
        return hmac.compare_digest(blake2b256(fs + message)[:SOUNDNESS_BYTES], e_bytes)
    except (ValueError, TypeError):
        return False


def prove_cor_dlog_sigma(
    real_index: int,
    real_secret_bytes32: bytes,
    ring_pubkeys33: Sequence[bytes],
    message: bytes,
    *,
    aux_rand: bytes | None = None,
) -> bytes:
    """Produce a consensus-exact `(56*k)`-byte Ergo L1 left-nested binary
    `COR(...COR(ProveDlog(pk_0), ProveDlog(pk_1))..., ProveDlog(pk_{k-1}))` DFS `SigSerializer`
    proof (`e_root || prefix_xor[k-2] || ... || prefix_xor[0] || z_0 || ... || z_{k-1}`) (T3-06).
    """
    return _prove_ring(real_index, real_secret_bytes32, ring_pubkeys33, message, aux_rand)


def _prove_ring(
    real_index: int,
    real_secret_bytes32: bytes,
    ring_pubkeys33: Sequence[bytes],
    message: bytes,
    aux_rand: bytes | None,
    co_secret32: bytes | None = None,
) -> bytes:
    ring_pubkeys33 = tuple(bytes(pk) for pk in ring_pubkeys33)
    message = bytes(message)
    k = len(ring_pubkeys33)
    if k < 2:
        raise SigmaProverError("COR ring requires at least 2 pubkeys", error_code="E_BAD_COR")
    if not (0 <= real_index < k):
        raise SigmaProverError("real_index out of ring bounds", error_code="E_BAD_COR_INDEX")
    if len(real_secret_bytes32) != 32:
        raise SigmaProverError("real_secret_bytes32 must be 32 bytes", error_code="E_BAD_SECRET")
    x_real = int.from_bytes(real_secret_bytes32, "big")
    if not (1 <= x_real < N):
        raise SigmaProverError("real secret out of secp256k1 range", error_code="E_BAD_SECRET")
    pk_real = encode_point(_point_mul(x_real, G))
    for pk in ring_pubkeys33:
        validate_pubkey(pk)
    if pk_real != ring_pubkeys33[real_index]:
        raise SigmaProverError("real secret does not match ring_pubkeys33[real_index]", error_code="E_COR_KEY_MISMATCH")

    co_pk33 = b""
    if co_secret32 is not None:
        x_co = int.from_bytes(co_secret32, "big")
        if len(co_secret32) != 32 or not 1 <= x_co < N:
            raise SigmaProverError("invalid co-secret", error_code="E_BAD_SECRET")
        co_pk33 = encode_point(_point_mul(x_co, G))

    # All leaves, including simulations, must replay together if entropy repeats.
    # Include the real index even for the co-signer and rings with repeated keys.
    aux_rand = _nonce_aux_rand(aux_rand)
    domain = b"valun/ergo/cand-cor/1" if co_pk33 else b"valun/ergo/cor/1"
    statement = blake2b256(real_index.to_bytes(4, "big") + b"".join(ring_pubkeys33) + co_pk33)

    def ring_scalar(role: bytes, index: int) -> int:
        return hedged_nonce_scalar(
            x_real.to_bytes(32, "big"), pk_real, message, domain=domain + role,
            aux_rand=aux_rand, salt=statement + index.to_bytes(4, "big"),
        )

    r_real = ring_scalar(b"/real", real_index)
    a_real33 = encode_point(_point_mul(r_real, G))
    e_list: list[bytes] = [b""] * k
    z_list: list[int] = [0] * k
    leaves: list[bytes] = [b""] * k

    for idx, pk33 in enumerate(ring_pubkeys33):
        if idx == real_index:
            leaves[idx] = _fs_leaf(_ergo_prop_prove_dlog(pk33), a_real33)
        else:
            e_sim = ring_scalar(b"/sim-e", idx).to_bytes(32, "big")[:SOUNDNESS_BYTES]
            z_sim = ring_scalar(b"/sim-z", idx)
            e_sim_int = int.from_bytes(e_sim, "big")
            epk = _point_mul(e_sim_int, decode_point(pk33))
            if epk is None:
                raise SigmaProverError("degenerate simulated ring point", error_code="E_BAD_COR")
            neg_epk = (epk[0], (-epk[1]) % P)
            a_sim_pt = _point_add(_point_mul(z_sim, G), neg_epk)
            if a_sim_pt is None:
                raise SigmaProverError("degenerate simulated commitment", error_code="E_BAD_COR")
            e_list[idx] = e_sim
            z_list[idx] = z_sim
            leaves[idx] = _fs_leaf(_ergo_prop_prove_dlog(pk33), encode_point(a_sim_pt))

    # Left-associative binary COR matching ErgoScript `h0 || h1 || ... || h_{k-1}`
    cor_node = leaves[0]
    for leaf_b in leaves[1:]:
        cor_node = _fs_cor([cor_node, leaf_b])
    root = cor_node
    if co_secret32 is not None:
        r_co = hedged_nonce_scalar(
            x_co.to_bytes(32, "big"), co_pk33, message, domain=domain + b"/co",
            aux_rand=aux_rand, salt=statement + k.to_bytes(4, "big"),
        )
        co_leaf = _fs_leaf(_ergo_prop_prove_dlog(co_pk33), encode_point(_point_mul(r_co, G)))
        root = _fs_cand([cor_node, co_leaf])
    e_root = blake2b256(root + message)[:SOUNDNESS_BYTES]
    other_es = [e_list[i] for i in range(k) if i != real_index]
    e_real = _xor_bytes24([e_root, *other_es])
    e_real_int = int.from_bytes(e_real, "big")
    z_real = (r_real + e_real_int * x_real) % N
    e_list[real_index] = e_real
    z_list[real_index] = z_real

    # Exact Ergo L1 SigSerializer DFS layout:
    #   e_root (24B) || prefix_xor[k-2] || ... || prefix_xor[0] || z_0 || ... || z_{k-1}
    out = bytearray(e_root)
    prefix_xors: list[bytes] = []
    acc = bytearray(SOUNDNESS_BYTES)
    for idx in range(k - 1):
        for b_i in range(SOUNDNESS_BYTES):
            acc[b_i] ^= e_list[idx][b_i]
        prefix_xors.append(bytes(acc))
    for px in reversed(prefix_xors):
        out.extend(px)
    for z_i in z_list:
        out.extend(z_i.to_bytes(32, "big"))
    if co_secret32 is not None:
        z_co = (r_co + int.from_bytes(e_root, "big") * x_co) % N
        out.extend(z_co.to_bytes(32, "big"))
    return bytes(out)


def verify_cor_dlog_sigma(ring_pubkeys33: Sequence[bytes], message: bytes, proof: bytes) -> bool:
    """Statelessly verify a consensus-exact Ergo L1 left-nested binary `COR(ProveDlog(pk_0), ...)` DFS proof (T3-06)."""
    try:
        k = len(ring_pubkeys33)
        expected_len = (SOUNDNESS_BYTES + 32) * k
        if k < 2 or len(proof) != expected_len:
            return False
        pos = 0
        e_root = proof[pos : pos + SOUNDNESS_BYTES]
        pos += SOUNDNESS_BYTES
        outer_to_inner: list[bytes] = []
        for _ in range(k - 1):
            outer_to_inner.append(proof[pos : pos + SOUNDNESS_BYTES])
            pos += SOUNDNESS_BYTES
        prefix_xors = list(reversed(outer_to_inner))  # pref[0], ..., pref[k-2]
        e_list: list[bytes] = [prefix_xors[0]]
        for idx in range(1, k - 1):
            e_list.append(_xor_bytes24([prefix_xors[idx], prefix_xors[idx - 1]]))
        e_list.append(_xor_bytes24([e_root, prefix_xors[k - 2]]))

        leaves: list[bytes] = []
        for idx, pk33 in enumerate(ring_pubkeys33):
            validate_pubkey(pk33)
            z_i = int.from_bytes(proof[pos : pos + 32], "big")
            pos += 32
            if z_i >= N:
                return False
            e_int = int.from_bytes(e_list[idx], "big")
            epk = _point_mul(e_int, decode_point(pk33))
            if epk is None:
                return False
            neg_epk = (epk[0], (-epk[1]) % P)
            a_pt = _point_add(_point_mul(z_i, G), neg_epk)
            if a_pt is None:
                return False
            leaves.append(_fs_leaf(_ergo_prop_prove_dlog(pk33), encode_point(a_pt)))
        cor_node = leaves[0]
        for leaf_b in leaves[1:]:
            cor_node = _fs_cor([cor_node, leaf_b])
        expected_root = blake2b256(cor_node + message)[:SOUNDNESS_BYTES]
        return hmac.compare_digest(e_root, expected_root)
    except Exception:
        return False


def prove_cand_cor_dlog_sigma(
    real_index: int,
    real_ring_secret32: bytes,
    ring_pubkeys33: Sequence[bytes],
    co_secret32: bytes,
    message: bytes,
    *,
    aux_rand: bytes | None = None,
) -> bytes:
    """Produce a consensus-exact `(24 + (k-1)*56 + 32 + 32)`-byte Ergo L1
    `CAND(COR(ProveDlog(pk_0), ..., ProveDlog(pk_{k-1})), ProveDlog(coPk))` Sigma proof
    (exact 256B spending proof for V15 / V17 Path 2 Anonymous 1-of-4 House Ring Factoring!).
    """
    if co_secret32 is None:
        raise SigmaProverError("missing co-secret", error_code="E_BAD_SECRET")
    return _prove_ring(real_index, real_ring_secret32, ring_pubkeys33, message, aux_rand, co_secret32)


def verify_cand_cor_dlog_sigma(
    ring_pubkeys33: Sequence[bytes],
    co_pubkey33: bytes,
    message: bytes,
    proof: bytes,
) -> bool:
    """Statelessly verify a consensus-exact Ergo L1 `CAND(nested_left_COR(k), ProveDlog(coPk))` proof."""
    try:
        k = len(ring_pubkeys33)
        expected_len = SOUNDNESS_BYTES * k + 32 * (k + 1)
        if k < 2 or len(proof) != expected_len:
            return False
        validate_pubkey(co_pubkey33)
        pos = 0
        e_root = proof[pos : pos + SOUNDNESS_BYTES]
        pos += SOUNDNESS_BYTES
        # Read outer-to-inner left-subtree challenges: pref[k-2], ..., pref[0]
        outer_to_inner: list[bytes] = []
        for _ in range(k - 1):
            outer_to_inner.append(proof[pos : pos + SOUNDNESS_BYTES])
            pos += SOUNDNESS_BYTES
        pref = list(reversed(outer_to_inner))  # pref[0] = e_0, pref[1] = e_0^e_1, ...
        e_list: list[bytes] = [pref[0]]
        for idx in range(1, k - 1):
            e_list.append(_xor_bytes24([pref[idx], pref[idx - 1]]))
        e_list.append(_xor_bytes24([e_root, pref[k - 2]]))

        z_list: list[int] = []
        for _ in range(k):
            z_i = int.from_bytes(proof[pos : pos + 32], "big")
            pos += 32
            if z_i >= N:
                return False
            z_list.append(z_i)
        z_co = int.from_bytes(proof[pos : pos + 32], "big")
        if z_co >= N:
            return False

        cor_leaves: list[bytes] = []
        for pk33, e_i, z_i in zip(ring_pubkeys33, e_list, z_list):
            validate_pubkey(pk33)
            epk = _point_mul(int.from_bytes(e_i, "big"), decode_point(pk33))
            if epk is None:
                return False
            a_pt = _point_add(_point_mul(z_i, G), (epk[0], (-epk[1]) % P))
            if a_pt is None:
                return False
            cor_leaves.append(_fs_leaf(_ergo_prop_prove_dlog(pk33), encode_point(a_pt)))

        epk_co = _point_mul(int.from_bytes(e_root, "big"), decode_point(co_pubkey33))
        if epk_co is None:
            return False
        a_co = _point_add(_point_mul(z_co, G), (epk_co[0], (-epk_co[1]) % P))
        if a_co is None:
            return False
        cor_node = cor_leaves[0]
        for leaf_b in cor_leaves[1:]:
            cor_node = _fs_cor([cor_node, leaf_b])
        fs_root = _fs_cand([cor_node, _fs_leaf(_ergo_prop_prove_dlog(co_pubkey33), encode_point(a_co))])
        expected_root = blake2b256(fs_root + message)[:SOUNDNESS_BYTES]
        return hmac.compare_digest(expected_root, e_root)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 3. Protocol-Bounded Non-Custodial `bankHotPk` Ergo L1 Operational Signer
# ---------------------------------------------------------------------------


def _norm_assets(box: dict[str, Any]) -> list[tuple[str, int]]:
    return [(str(a["tokenId"]), int(a["amount"])) for a in (box.get("assets") or [])]


class ProtocolBoundedBankSigner:
    """Strict non-custodial Ergo 6.0.8 L1 operational signer holding ONLY `bankHotPk` (NEVER `ownerColdPk`).

    Enforces ALL L1 ErgoScript invariants in Python BEFORE producing a single proof byte:
      - V15 Solvency Vault Action 0 (`sign_v15_blinded_underwrite`):
        Produces exact 88-byte `CAND(proveDlog(deltaR), proveDlog(bankHotPk))` proof on INPUTS(0).
      - V15 Solvency Vault Action 1 (`sign_v15_public_solvency_attest`):
        Zero ERG outflow (`selfOut.value >= SELF.value`), exact `C_liab == L*H + rLiabPoint`,
        produces exact 88-byte `CAND(proveDlog(rLiabPoint), proveDlog(bankHotPk))` proof on INPUTS(0).
      - V12 Autonomous Bank Vault Action 3 (`sign_v12_clearing_toll_anchor`):
        Zero ERG outflow (`selfOut.value >= SELF.value + toll`), updates `R7` & `R8` Scorex AVL+ root,
        produces exact 56-byte `ProveDlog(bankHotPk)` proof on INPUTS(0).
    """

    def __init__(
        self,
        *,
        bank_hot_secret32: bytes,
        bank_hot_pubkey33: bytes,
        v15_vault_ergo_tree_hex: str,
        v15_bill_ergo_tree_hex: str,
        v12_vault_ergo_tree_hex: str,
        v16_vault_ergo_tree_hex: str | None = None,
        v17_vault_ergo_tree_hex: str | None = None,
        v17_bill_ergo_tree_hex: str | None = None,
        v14_bill_ergo_tree_hex: str | None = None,
        owner_treasury_pubkey33: bytes | None = None,
    ) -> None:
        if len(bank_hot_secret32) != 32:
            raise SigmaProverError("bank_hot_secret32 must be 32 bytes", error_code="E_BAD_HOT_KEY")
        validate_pubkey(bank_hot_pubkey33)
        s = int.from_bytes(bank_hot_secret32, "big")
        if encode_point(_point_mul(s, G)) != bank_hot_pubkey33:
            raise SigmaProverError("bank_hot_secret32 does not match bank_hot_pubkey33", error_code="E_HOT_KEY_MISMATCH")
        self._hot_sk32 = bytes(bank_hot_secret32)
        self.bank_hot_pubkey33 = bytes(bank_hot_pubkey33)
        self.v15_vault_tree = v15_vault_ergo_tree_hex.lower()
        self.v15_bill_tree = v15_bill_ergo_tree_hex.lower()
        self.v15_bill_hash32 = blake2b256(bytes.fromhex(self.v15_bill_tree))
        self.v12_vault_tree = v12_vault_ergo_tree_hex.lower()
        self.v16_vault_tree = v16_vault_ergo_tree_hex.lower() if v16_vault_ergo_tree_hex else None
        self.v17_vault_tree = v17_vault_ergo_tree_hex.lower() if v17_vault_ergo_tree_hex else None
        self.v17_bill_tree = v17_bill_ergo_tree_hex.lower() if v17_bill_ergo_tree_hex else None
        self.v17_bill_hash32 = blake2b256(bytes.fromhex(self.v17_bill_tree)) if self.v17_bill_tree else None
        self.v14_bill_tree = v14_bill_ergo_tree_hex.lower() if v14_bill_ergo_tree_hex else None
        self.v14_bill_hash32 = blake2b256(bytes.fromhex(self.v14_bill_tree)) if self.v14_bill_tree else None
        self.v17_dual_pins64 = (self.v17_bill_hash32 + self.v14_bill_hash32) if (self.v17_bill_hash32 and self.v14_bill_hash32) else None
        treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX) if owner_treasury_pubkey33 is None else bytes(owner_treasury_pubkey33)
        validate_pubkey(treasury_pk)
        self.owner_treasury_pubkey33 = treasury_pk
        self.owner_treasury_ergo_tree_hex = p2pk_ergo_tree_hex(treasury_pk).lower()

    def _assert_v15_vault_input(self, vault_box: dict[str, Any]) -> tuple[bytes, list[int], bytes, bytes]:
        if str(vault_box.get("ergoTree", "")).lower() != self.v15_vault_tree:
            raise SigmaProverError("input box is not a canonical V15 ZK Solvency Vault", error_code="E_NOT_V15_VAULT")
        regs = _normalize_registers(vault_box.get("additionalRegisters"))
        keys66 = decode_sigma_coll_byte(regs["R4"].hex())
        if len(keys66) != 66 or keys66[33:66] != self.bank_hot_pubkey33:
            raise SigmaProverError("V15 Vault R4 bankHotPk does not match this node", error_code="E_WRONG_BANK_HOT_PK")
        meta = decode_sigma_coll_long(regs["R5"].hex())
        if len(meta) != 3:
            raise SigmaProverError("V15 Vault R5 must have 3 longs", error_code="E_BAD_V15_R5")
        c_liab33 = decode_sigma_group_element(regs["R6"].hex())
        r7_hash32 = decode_sigma_coll_byte(regs["R7"].hex())
        if r7_hash32 != self.v15_bill_hash32:
            raise SigmaProverError("V15 Vault R7 bill hash mismatch", error_code="E_BAD_V15_R7")
        return keys66, meta, c_liab33, r7_hash32

    def _assert_v12_vault_input(self, vault_box: dict[str, Any]) -> tuple[bytes, bytes, list[int], list[int]]:
        if str(vault_box.get("ergoTree", "")).lower() != self.v12_vault_tree:
            raise SigmaProverError("input box is not a canonical V12 Autonomous Bank Vault", error_code="E_NOT_V12_VAULT")
        regs = _normalize_registers(vault_box.get("additionalRegisters"))
        keys66 = decode_sigma_coll_byte(regs["R4"].hex())
        if len(keys66) != 66 or keys66[33:66] != self.bank_hot_pubkey33:
            raise SigmaProverError("V12 Vault R4 bankHotPk does not match this node", error_code="E_WRONG_BANK_HOT_PK")
        r5_hashes = decode_sigma_coll_byte(regs["R5"].hex())
        r6_params = decode_sigma_coll_long(regs["R6"].hex())
        r7_acct = decode_sigma_coll_long(regs["R7"].hex())
        if len(r6_params) != 5 or len(r7_acct) != 4:
            raise SigmaProverError("malformed V12 R6/R7 registers", error_code="E_BAD_V12_REGS")
        return keys66, r5_hashes, r6_params, r7_acct

    def sign_v15_blinded_underwrite(
        self,
        *,
        vault_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        delta_r_scalar: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V15 Action 0 signer (`CAND(proveDlog(deltaR), proveDlog(bankHotPk))`)."""
        keys66, meta, c_liab_in33, r7_hash32 = self._assert_v15_vault_input(vault_box)
        min_floor, max_bills, active_bills = meta
        dr = int(delta_r_scalar) % N
        if not (1 <= dr < N):
            raise SigmaProverError("delta_r_scalar must be non-zero mod N", error_code="E_BAD_DELTA_R")
        dr_pt33 = encode_point(_point_mul(dr, G))

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(vault_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the V15 Solvency Vault", error_code="E_VAULT_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(0):
            raise SigmaProverError("V15 Action 0 requires extension #0 == 0200", error_code="E_BAD_ACTION")
        if ext.get("1") != ("07" + dr_pt33.hex()):
            raise SigmaProverError("V15 Action 0 extension #1 does not match deltaR point", error_code="E_BAD_DELTA_R_EXT")

        outs = unsigned_tx["outputs"]
        if len(outs) < 2:
            raise SigmaProverError("V15 Action 0 requires Vault (OUT 0) + V15 Bill (OUT 1)", error_code="E_BAD_OUTPUTS")
        out0, out1 = outs[0], outs[1]
        if str(out0["ergoTree"]).lower() != self.v15_vault_tree:
            raise SigmaProverError("OUTPUTS(0) must preserve V15 Vault script", error_code="E_VAULT_SCRIPT_TAMPER")
        if int(out0["value"]) < min_floor:
            raise SigmaProverError("OUTPUTS(0) breaches V15 minReserveFloor", error_code="E_FLOOR_BREACH")
        if _norm_assets(out0) != _norm_assets(vault_box):
            raise SigmaProverError("OUTPUTS(0) must preserve Vault singleton NFT", error_code="E_NFT_TAMPER")
        if blake2b256(bytes.fromhex(str(out1["ergoTree"]))) != r7_hash32:
            raise SigmaProverError("OUTPUTS(1) is not a pinned V15 Dark-Pool Bill", error_code="E_BILL_SCRIPT_TAMPER")

        o0_regs = _normalize_registers(out0.get("additionalRegisters"))
        o1_regs = _normalize_registers(out1.get("additionalRegisters"))
        if decode_sigma_coll_byte(o0_regs["R4"].hex()) != keys66:
            raise SigmaProverError("OUTPUTS(0) R4 keys tampered", error_code="E_R4_TAMPER")
        o0_meta = decode_sigma_coll_long(o0_regs["R5"].hex())
        if o0_meta != [min_floor, max_bills, active_bills + 1] or active_bills >= max_bills:
            raise SigmaProverError("OUTPUTS(0) R5 activeBillCount invariant violated", error_code="E_R5_TAMPER")
        c_liab_out33 = decode_sigma_group_element(o0_regs["R6"].hex())
        c_new_bill33 = decode_sigma_group_element(o1_regs["R6"].hex())
        expected_out_pt = _point_add(_point_add(decode_point(c_liab_in33), decode_point(c_new_bill33)), decode_point(dr_pt33))
        if expected_out_pt is None or encode_point(expected_out_pt) != c_liab_out33:
            raise SigmaProverError("homomorphic liability check C_liab_out == C_liab * C_bill * deltaR failed", error_code="E_HOMOMORPHIC_MISMATCH")

        # Refuse any unexpected non-protocol extra outputs (only Vault, Bill, and Miner Fee allowed when self-funded!)
        for extra_idx, extra_out in enumerate(outs[2:], start=2):
            if str(extra_out["ergoTree"]).lower() != ERGO_MINER_FEE_TREE_HEX.lower() and len(unsigned_tx["inputs"]) == 1:
                raise SigmaProverError(
                    f"self-funded V15 Action 0 forbids extra output[{extra_idx}] outside miner fee",
                    error_code="E_UNAUTHORIZED_OUTPUT",
                )

        msg = tx_bytes_to_sign(unsigned_tx)
        # Contract line 95: sigmaProp(blindUnderwriteOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
        # Child order in CAND matches left-to-right ErgoScript evaluation: [var1Pt (deltaR), bankHotPk]!
        proof88 = prove_cand_dlog_sigma([dr.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([dr_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 0,
            "sigma_tree": "CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
        }

    def sign_v15_public_solvency_attest(
        self,
        *,
        vault_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        r_liab_scalar: int,
        disclosed_total_liabilities_nanoerg: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V15 Action 1 signer (`CAND(proveDlog(rLiabPoint), proveDlog(bankHotPk))`).
        Strictly enforces ZERO ERG outflow (`selfOut.value >= SELF.value`).
        """
        keys66, meta, c_liab33, _ = self._assert_v15_vault_input(vault_box)
        min_floor, max_bills, active_bills = meta
        r_liab = int(r_liab_scalar) % N
        total_liab = int(disclosed_total_liabilities_nanoerg)
        if not (1 <= r_liab < N) or total_liab < 0:
            raise SigmaProverError("invalid r_liab_scalar or disclosed liabilities", error_code="E_BAD_SOLVENCY_PARAMS")
        r_liab_pt33 = encode_point(_point_mul(r_liab, G))

        # Verify algebraic opening C_liab == total_liab * H + r_liab * G
        lhs = _point_add(_point_mul(total_liab, H_POINT) if total_liab > 0 else None, _point_mul(r_liab, G))
        if lhs is None or encode_point(lhs) != c_liab33:
            raise SigmaProverError("C_liab != disclosed_total_liabilities * H + r_liab * G", error_code="E_SOLVENCY_OPENING_MISMATCH")

        vault_val = int(vault_box["value"])
        if vault_val < total_liab + min_floor:
            raise SigmaProverError(
                f"vault insolvent: {vault_val} < {total_liab} + {min_floor}",
                error_code="E_VAULT_INSOLVENT",
            )

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(vault_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the V15 Solvency Vault", error_code="E_VAULT_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(1):
            raise SigmaProverError("V15 Action 1 requires extension #0 == 0201", error_code="E_BAD_ACTION")
        if ext.get("1") != ("07" + r_liab_pt33.hex()):
            raise SigmaProverError("V15 Action 1 extension #1 does not match rLiabPoint", error_code="E_BAD_RLIAB_EXT")
        if ext.get("2") != sigma_long(total_liab):
            raise SigmaProverError("V15 Action 1 extension #2 does not match disclosedTotalLiabilities", error_code="E_BAD_LIAB_EXT")

        out0 = unsigned_tx["outputs"][0]
        if str(out0["ergoTree"]).lower() != self.v15_vault_tree:
            raise SigmaProverError("OUTPUTS(0) must preserve V15 Vault script", error_code="E_VAULT_SCRIPT_TAMPER")
        if int(out0["value"]) < vault_val:
            raise SigmaProverError("V15 Action 1 forbids ANY vault ERG outflow (selfOut.value < SELF.value)", error_code="E_OUTFLOW_FORBIDDEN")
        if _norm_assets(out0) != _norm_assets(vault_box):
            raise SigmaProverError("OUTPUTS(0) must preserve Vault singleton NFT", error_code="E_NFT_TAMPER")
        o0_regs = _normalize_registers(out0.get("additionalRegisters"))
        if decode_sigma_coll_byte(o0_regs["R4"].hex()) != keys66:
            raise SigmaProverError("OUTPUTS(0) R4 keys tampered", error_code="E_R4_TAMPER")
        if decode_sigma_coll_long(o0_regs["R5"].hex()) != [min_floor, max_bills, active_bills]:
            raise SigmaProverError("OUTPUTS(0) R5 meta must remain unchanged in Action 1", error_code="E_R5_TAMPER")
        if decode_sigma_group_element(o0_regs["R6"].hex()) != c_liab33:
            raise SigmaProverError("OUTPUTS(0) R6 C_liab must remain unchanged in Action 1", error_code="E_R6_TAMPER")

        msg = tx_bytes_to_sign(unsigned_tx)
        # Contract line 111: sigmaProp(solvencyOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
        proof88 = prove_cand_dlog_sigma([r_liab.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([r_liab_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 1,
            "sigma_tree": "CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
        }

    def sign_v12_clearing_toll_anchor(
        self,
        *,
        vault_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        toll_collected_nanoerg: int,
        cleared_count: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V12 Action 3 signer (`ProveDlog(bankHotPk)`).
        Strictly enforces ZERO ERG outflow (`selfOut.value >= SELF.value + toll`).
        """
        keys66, r5_hashes, r6_params, r7_acct = self._assert_v12_vault_input(vault_box)
        active, cum_fees, cum_losses, total_settled = r7_acct
        toll = int(toll_collected_nanoerg)
        cleared = int(cleared_count)
        if toll < 0 or cleared < 0:
            raise SigmaProverError("toll and cleared_count must be non-negative", error_code="E_BAD_TOLL")

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(vault_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the V12 Bank Vault", error_code="E_VAULT_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(3):
            raise SigmaProverError("V12 Action 3 requires extension #0 == 0203", error_code="E_BAD_ACTION")
        if ext.get("1") != sigma_long(toll) or ext.get("2") != sigma_long(cleared):
            raise SigmaProverError("V12 Action 3 extension #1/#2 mismatch", error_code="E_BAD_TOLL_EXT")

        out0 = unsigned_tx["outputs"][0]
        if str(out0["ergoTree"]).lower() != self.v12_vault_tree:
            raise SigmaProverError("OUTPUTS(0) must preserve V12 Vault script", error_code="E_VAULT_SCRIPT_TAMPER")
        if int(out0["value"]) < int(vault_box["value"]) + toll:
            raise SigmaProverError("V12 Action 3 requires selfOut.value >= SELF.value + toll", error_code="E_TOLL_UNDERPAID")
        if _norm_assets(out0) != _norm_assets(vault_box):
            raise SigmaProverError("OUTPUTS(0) must preserve V12 Bank NFT", error_code="E_NFT_TAMPER")
        o0_regs = _normalize_registers(out0.get("additionalRegisters"))
        if decode_sigma_coll_byte(o0_regs["R4"].hex()) != keys66:
            raise SigmaProverError("OUTPUTS(0) R4 tampered", error_code="E_R4_TAMPER")
        if decode_sigma_coll_byte(o0_regs["R5"].hex()) != r5_hashes:
            raise SigmaProverError("OUTPUTS(0) R5 tampered", error_code="E_R5_TAMPER")
        if decode_sigma_coll_long(o0_regs["R6"].hex()) != r6_params:
            raise SigmaProverError("OUTPUTS(0) R6 risk params tampered", error_code="E_R6_TAMPER")
        if decode_sigma_coll_long(o0_regs["R7"].hex()) != [active, cum_fees + toll, cum_losses, total_settled + cleared]:
            raise SigmaProverError("OUTPUTS(0) R7 accounting invariant violated", error_code="E_R7_TAMPER")
        out_digest = decode_sigma_coll_byte(o0_regs["R8"].hex())
        if len(out_digest) != 32:
            raise SigmaProverError("OUTPUTS(0) R8 Scorex AVL+ digest must be 32 bytes", error_code="E_BAD_R8")

        msg = tx_bytes_to_sign(unsigned_tx)
        # Contract line 182: sigmaProp(selfPreserved && validToll && acctOk) && proveDlog(bankHotPk)
        proof56 = prove_dlog_sigma(self._hot_sk32, msg)
        if not verify_dlog_sigma(self.bank_hot_pubkey33, msg, proof56):
            raise SigmaProverError("self-verification failed for DLog Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 3,
            "sigma_tree": "ProveDlog(bankHotPk)",
            "proof_bytes_hex": proof56.hex(),
            "extension": dict(ext),
        }

    # ------------------------------------------------------------------
    # V16 Unified Dark-Pool Clearing Bank & L1-Enforced Treasury Signers
    # ------------------------------------------------------------------

    def _assert_v16_vault_input(self, vault_box: dict[str, Any]) -> tuple[bytes, list[int], bytes, bytes, bytes]:
        if not self.v16_vault_tree:
            raise SigmaProverError("V16 Dark-Pool Clearing Bank ErgoTree not configured on signer", error_code="E_V16_NOT_CONFIGURED")
        if str(vault_box.get("ergoTree", "")).lower() != self.v16_vault_tree:
            raise SigmaProverError("input box is not a canonical V16 Dark-Pool Clearing Bank Vault", error_code="E_NOT_V16_VAULT")
        regs = _normalize_registers(vault_box.get("additionalRegisters"))
        keys99 = decode_sigma_coll_byte(regs["R4"].hex())
        if len(keys99) != 99:
            raise SigmaProverError("V16 Vault R4 must be 99 bytes (cold||hot||ownerTreasury)", error_code="E_BAD_V16_R4")
        if keys99[33:66] != self.bank_hot_pubkey33:
            raise SigmaProverError("V16 Vault R4 bankHotPk does not match this node", error_code="E_WRONG_BANK_HOT_PK")
        if keys99[66:99] != self.owner_treasury_pubkey33:
            raise SigmaProverError("V16 Vault R4 ownerTreasuryPk does not match canonical OWNER_TREASURY_ADDRESS", error_code="E_WRONG_OWNER_TREASURY")
        meta = decode_sigma_coll_long(regs["R5"].hex())
        if len(meta) != 5:
            raise SigmaProverError("V16 Vault R5 must have 5 longs", error_code="E_BAD_V16_R5")
        c_liab33 = decode_sigma_group_element(regs["R6"].hex())
        r7_hash32 = decode_sigma_coll_byte(regs["R7"].hex())
        if r7_hash32 != self.v15_bill_hash32:
            raise SigmaProverError("V16 Vault R7 V15 bill hash mismatch", error_code="E_BAD_V16_R7")
        r8_avl32 = decode_sigma_coll_byte(regs["R8"].hex())
        if len(r8_avl32) != 32:
            raise SigmaProverError("V16 Vault R8 AVL+ digest must be 32 bytes", error_code="E_BAD_V16_R8")
        return keys99, meta, c_liab33, r7_hash32, r8_avl32

    def _assert_v16_self_out_common(
        self,
        *,
        vault_box: dict[str, Any],
        out0: dict[str, Any],
        keys99: bytes,
        min_floor: int,
        sweep_buffer: int,
        max_bills: int,
        r7_hash32: bytes,
    ) -> tuple[list[int], bytes, bytes]:
        if str(out0["ergoTree"]).lower() != self.v16_vault_tree:
            raise SigmaProverError("OUTPUTS(0) must preserve V16 Vault script", error_code="E_VAULT_SCRIPT_TAMPER")
        if _norm_assets(out0) != _norm_assets(vault_box):
            raise SigmaProverError("OUTPUTS(0) must preserve V16 Vault singleton NFT", error_code="E_NFT_TAMPER")
        if int(out0["value"]) < min_floor:
            raise SigmaProverError("OUTPUTS(0) breaches V16 minReserveFloor", error_code="E_FLOOR_BREACH")
        o0_regs = _normalize_registers(out0.get("additionalRegisters"))
        if decode_sigma_coll_byte(o0_regs["R4"].hex()) != keys99:
            raise SigmaProverError("OUTPUTS(0) R4 immutable keys tampered", error_code="E_R4_TAMPER")
        if decode_sigma_coll_byte(o0_regs["R7"].hex()) != r7_hash32:
            raise SigmaProverError("OUTPUTS(0) R7 bill hash tampered", error_code="E_R7_TAMPER")
        out_avl32 = decode_sigma_coll_byte(o0_regs["R8"].hex())
        if len(out_avl32) != 32:
            raise SigmaProverError("OUTPUTS(0) R8 Scorex AVL+ digest must be 32 bytes", error_code="E_BAD_R8")
        out_meta = decode_sigma_coll_long(o0_regs["R5"].hex())
        if len(out_meta) != 5 or out_meta[:3] != [min_floor, sweep_buffer, max_bills]:
            raise SigmaProverError("OUTPUTS(0) R5 immutable floor/buffer/maxBills tampered", error_code="E_R5_TAMPER")
        out_liab33 = decode_sigma_group_element(o0_regs["R6"].hex())
        return out_meta, out_liab33, out_avl32

    def sign_v16_blinded_underwrite(
        self,
        *,
        vault_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        delta_r_scalar: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V16 Action 0 signer (`CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))`).
        Enforces strictly ZERO vault ERG outflow (`selfOut.value >= SELF.value`).
        """
        keys99, meta, c_liab_in33, r7_hash32, _ = self._assert_v16_vault_input(vault_box)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta
        dr = int(delta_r_scalar) % N
        if not (1 <= dr < N):
            raise SigmaProverError("delta_r_scalar must be non-zero mod N", error_code="E_BAD_DELTA_R")
        dr_pt33 = encode_point(_point_mul(dr, G))

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(vault_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the V16 Clearing Bank Vault", error_code="E_VAULT_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(0):
            raise SigmaProverError("V16 Action 0 requires extension #0 == 0200", error_code="E_BAD_ACTION")
        if ext.get("1") != ("07" + dr_pt33.hex()):
            raise SigmaProverError("V16 Action 0 extension #1 does not match deltaR point", error_code="E_BAD_DELTA_R_EXT")

        outs = unsigned_tx["outputs"]
        if len(outs) < 2:
            raise SigmaProverError("V16 Action 0 requires Vault (OUT 0) + V15 Bill (OUT 1)", error_code="E_BAD_OUTPUTS")
        out0, out1 = outs[0], outs[1]
        if int(out0["value"]) < int(vault_box["value"]):
            raise SigmaProverError("V16 Action 0 forbids ANY vault ERG outflow (selfOut.value < SELF.value)", error_code="E_OUTFLOW_FORBIDDEN")
        out_meta, c_liab_out33, _ = self._assert_v16_self_out_common(
            vault_box=vault_box, out0=out0, keys99=keys99,
            min_floor=min_floor, sweep_buffer=sweep_buffer, max_bills=max_bills, r7_hash32=r7_hash32,
        )
        if active_bills >= max_bills or out_meta[3] != active_bills + 1 or out_meta[4] != total_settled:
            raise SigmaProverError("V16 Action 0 R5 active/settled counter invariant violated", error_code="E_R5_TAMPER")
        if blake2b256(bytes.fromhex(str(out1["ergoTree"]))) != r7_hash32:
            raise SigmaProverError("OUTPUTS(1) is not a pinned V15 Dark-Pool Bill", error_code="E_BILL_SCRIPT_TAMPER")
        o1_regs = _normalize_registers(out1.get("additionalRegisters"))
        c_new_bill33 = decode_sigma_group_element(o1_regs["R6"].hex())
        expected_out_pt = _point_add(_point_add(decode_point(c_liab_in33), decode_point(c_new_bill33)), decode_point(dr_pt33))
        if expected_out_pt is None or encode_point(expected_out_pt) != c_liab_out33:
            raise SigmaProverError("homomorphic liability check C_liab_out == C_liab * C_bill * deltaR failed", error_code="E_HOMOMORPHIC_MISMATCH")

        msg = tx_bytes_to_sign(unsigned_tx)
        proof88 = prove_cand_dlog_sigma([dr.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([dr_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 0,
            "sigma_tree": "CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
        }

    def sign_v16_public_solvency_attest(
        self,
        *,
        vault_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        r_liab_scalar: int,
        disclosed_total_liabilities_nanoerg: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V16 Action 1 signer (`CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))`).
        Enforces ZERO vault ERG outflow and anchors 32B Scorex AVL+ root in R8.
        """
        keys99, meta, c_liab33, r7_hash32, _ = self._assert_v16_vault_input(vault_box)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta
        r_liab = int(r_liab_scalar) % N
        total_liab = int(disclosed_total_liabilities_nanoerg)
        if not (1 <= r_liab < N) or total_liab < 0:
            raise SigmaProverError("invalid r_liab_scalar or disclosed liabilities", error_code="E_BAD_SOLVENCY_PARAMS")
        r_liab_pt33 = encode_point(_point_mul(r_liab, G))
        lhs = _point_add(_point_mul(total_liab, H_POINT) if total_liab > 0 else None, _point_mul(r_liab, G))
        if lhs is None or encode_point(lhs) != c_liab33:
            raise SigmaProverError("C_liab != disclosed_total_liabilities * H + r_liab * G", error_code="E_SOLVENCY_OPENING_MISMATCH")
        vault_val = int(vault_box["value"])
        if vault_val < total_liab + min_floor:
            raise SigmaProverError(f"V16 vault insolvent: {vault_val} < {total_liab} + {min_floor}", error_code="E_VAULT_INSOLVENT")

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(vault_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the V16 Clearing Bank Vault", error_code="E_VAULT_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(1) or ext.get("1") != ("07" + r_liab_pt33.hex()) or ext.get("2") != sigma_long(total_liab):
            raise SigmaProverError("V16 Action 1 extension mismatch", error_code="E_BAD_ACTION_EXT")

        out0 = unsigned_tx["outputs"][0]
        if int(out0["value"]) < vault_val:
            raise SigmaProverError("V16 Action 1 forbids ANY vault ERG outflow", error_code="E_OUTFLOW_FORBIDDEN")
        out_meta, out_liab33, _ = self._assert_v16_self_out_common(
            vault_box=vault_box, out0=out0, keys99=keys99,
            min_floor=min_floor, sweep_buffer=sweep_buffer, max_bills=max_bills, r7_hash32=r7_hash32,
        )
        if out_meta[3] != active_bills or out_meta[4] != total_settled or out_liab33 != c_liab33:
            raise SigmaProverError("V16 Action 1 must preserve activeBills, totalSettled, and C_liab", error_code="E_R5_R6_TAMPER")

        msg = tx_bytes_to_sign(unsigned_tx)
        proof88 = prove_cand_dlog_sigma([r_liab.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([r_liab_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 1,
            "sigma_tree": "CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
        }

    def sign_v16_blinded_settlement(
        self,
        *,
        vault_box: dict[str, Any],
        settled_bill_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        delta_r_scalar: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V16 Action 3 signer (`CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))`).
        Atomically retires a settled pinned V15 Dark-Pool Bill (`INPUTS(0)` or `INPUTS(1)`),
        homomorphically subtracts its Pedersen commitment (`C_liab_in == C_liab_out * C_bill * deltaR`),
        and enforces strictly non-decreasing vault equity (`selfOut.value >= SELF.value`).
        """
        keys99, meta, c_liab_in33, r7_hash32, _ = self._assert_v16_vault_input(vault_box)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta
        if active_bills <= 0:
            raise SigmaProverError("cannot settle bill when V16 activeBills == 0", error_code="E_NO_ACTIVE_BILLS")
        dr = int(delta_r_scalar) % N
        if not (1 <= dr < N):
            raise SigmaProverError("delta_r_scalar must be non-zero mod N", error_code="E_BAD_DELTA_R")
        dr_pt33 = encode_point(_point_mul(dr, G))

        inputs = unsigned_tx["inputs"]
        if len(inputs) < 2:
            raise SigmaProverError("V16 Action 3 requires >= 2 inputs (V16 Vault + settled V15 Bill)", error_code="E_BAD_INPUTS")
        v_id = str(vault_box["boxId"])
        b_id = str(settled_bill_box["boxId"])
        if str(inputs[0]["boxId"]) == v_id and str(inputs[1]["boxId"]) == b_id:
            vault_idx = 0
        elif str(inputs[0]["boxId"]) == b_id and str(inputs[1]["boxId"]) == v_id:
            vault_idx = 1
        else:
            raise SigmaProverError("V16 Action 3 requires V16 Vault and settled V15 Bill in INPUTS(0..1)", error_code="E_BAD_SETTLE_INPUTS")

        if blake2b256(bytes.fromhex(str(settled_bill_box["ergoTree"]))) != r7_hash32:
            raise SigmaProverError("otherIn is not a pinned V15 Dark-Pool Bill", error_code="E_NOT_V15_BILL")
        b_regs = _normalize_registers(settled_bill_box.get("additionalRegisters"))
        c_bill33 = decode_sigma_group_element(b_regs["R6"].hex())

        ext = inputs[vault_idx].get("extension") or {}
        if ext.get("0") != sigma_byte(3) or ext.get("1") != ("07" + dr_pt33.hex()):
            raise SigmaProverError("V16 Action 3 extension #0/#1 mismatch", error_code="E_BAD_ACTION_EXT")

        outs = unsigned_tx["outputs"]
        if len(outs) < 2:
            raise SigmaProverError("V16 Action 3 requires Settlement Payout (OUT 0) + V16 Vault (OUT 1)", error_code="E_BAD_OUTPUTS")
        out0, self_out = outs[0], outs[1]
        if blake2b256(bytes.fromhex(str(out0["ergoTree"]))) == r7_hash32:
            raise SigmaProverError("V16 Action 3 OUTPUTS(0) cannot be a V15 bill (blocks Path 2/3 spoof)", error_code="E_V15_PATH_SPOOF")
        if int(self_out["value"]) < int(vault_box["value"]):
            raise SigmaProverError("V16 Action 3 forbids vault ERG outflow (selfOut.value < SELF.value)", error_code="E_OUTFLOW_FORBIDDEN")
        out_meta, c_liab_out33, _ = self._assert_v16_self_out_common(
            vault_box=vault_box, out0=self_out, keys99=keys99,
            min_floor=min_floor, sweep_buffer=sweep_buffer, max_bills=max_bills, r7_hash32=r7_hash32,
        )
        if out_meta[3] != active_bills - 1 or out_meta[4] != total_settled + 1:
            raise SigmaProverError("V16 Action 3 R5 active/settled transition violated", error_code="E_R5_TAMPER")

        # Verify homomorphic subtraction: C_liab_in == C_liab_out * C_bill * deltaR
        rhs = _point_add(_point_add(decode_point(c_liab_out33), decode_point(c_bill33)), decode_point(dr_pt33))
        if rhs is None or encode_point(rhs) != c_liab_in33:
            raise SigmaProverError("homomorphic subtraction C_liab_in == C_liab_out * C_bill * deltaR failed", error_code="E_HOMOMORPHIC_MISMATCH")

        msg = tx_bytes_to_sign(unsigned_tx)
        proof88 = prove_cand_dlog_sigma([dr.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([dr_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": vault_idx,
            "action": 3,
            "sigma_tree": "CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
        }

    def sign_v16_l1_treasury_sweep(
        self,
        *,
        vault_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        r_liab_scalar: int,
        disclosed_total_liabilities_nanoerg: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V16 Action 4 signer (`CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))`).
        Autonomously sweeps realized surplus STRICTLY to immutable `OWNER_TREASURY_ADDRESS` pinned
        in R4[66..99] while cryptographically proving `selfOut.value >= minFloor + sweepBuffer + L`!
        """
        keys99, meta, c_liab33, r7_hash32, _ = self._assert_v16_vault_input(vault_box)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta
        r_liab = int(r_liab_scalar) % N
        total_liab = int(disclosed_total_liabilities_nanoerg)
        if not (1 <= r_liab < N) or total_liab < 0:
            raise SigmaProverError("invalid r_liab_scalar or disclosed liabilities", error_code="E_BAD_SOLVENCY_PARAMS")
        r_liab_pt33 = encode_point(_point_mul(r_liab, G))
        lhs = _point_add(_point_mul(total_liab, H_POINT) if total_liab > 0 else None, _point_mul(r_liab, G))
        if lhs is None or encode_point(lhs) != c_liab33:
            raise SigmaProverError("C_liab != disclosed_total_liabilities * H + r_liab * G", error_code="E_SOLVENCY_OPENING_MISMATCH")

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(vault_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the V16 Clearing Bank Vault", error_code="E_VAULT_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(4) or ext.get("1") != ("07" + r_liab_pt33.hex()) or ext.get("2") != sigma_long(total_liab):
            raise SigmaProverError("V16 Action 4 extension #0/#1/#2 mismatch", error_code="E_BAD_ACTION_EXT")

        outs = unsigned_tx["outputs"]
        if len(outs) < 2 or len(outs) > 3:
            raise SigmaProverError("V16 Action 4 allows ONLY [Vault, OwnerTreasury, (MinerFee)] outputs", error_code="E_UNAUTHORIZED_OUTPUT")
        out0, out1 = outs[0], outs[1]
        out_meta, out_liab33, _ = self._assert_v16_self_out_common(
            vault_box=vault_box, out0=out0, keys99=keys99,
            min_floor=min_floor, sweep_buffer=sweep_buffer, max_bills=max_bills, r7_hash32=r7_hash32,
        )
        if out_meta[3] != active_bills or out_meta[4] != total_settled or out_liab33 != c_liab33:
            raise SigmaProverError("V16 Action 4 must preserve activeBills, totalSettled, and C_liab", error_code="E_R5_R6_TAMPER")
        min_post_sweep = min_floor + sweep_buffer + total_liab
        if int(out0["value"]) < min_post_sweep:
            raise SigmaProverError(
                f"V16 Action 4 sweep breaches minFloor + sweepBuffer + liab ({out0['value']} < {min_post_sweep})",
                error_code="E_INSOLVENT_SWEEP",
            )
        if str(out1["ergoTree"]).lower() != self.owner_treasury_ergo_tree_hex:
            raise SigmaProverError(
                "V16 Action 4 OUTPUTS(1) MUST be locked strictly to immutable OWNER_TREASURY_ADDRESS",
                error_code="E_TREASURY_HIJACK_BLOCKED",
            )
        if int(out1["value"]) < 1_000_000:
            raise SigmaProverError("V16 Action 4 treasury payout must be >= 1,000,000 nanoERG", error_code="E_DUST_SWEEP")
        if len(outs) == 3:
            out2 = outs[2]
            if str(out2["ergoTree"]).lower() != ERGO_MINER_FEE_TREE_HEX.lower():
                raise SigmaProverError("V16 Action 4 OUTPUTS(2) MUST be canonical Ergo miner fee script", error_code="E_ROGUE_THIRD_OUTPUT")
            if int(out2["value"]) > 5_000_000:
                raise SigmaProverError("V16 Action 4 miner fee exceeds 0.005 ERG L1 cap", error_code="E_EXCESSIVE_MINER_FEE")

        msg = tx_bytes_to_sign(unsigned_tx)
        proof88 = prove_cand_dlog_sigma([r_liab.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([r_liab_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 4,
            "sigma_tree": "CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
            "swept_to_owner_treasury_nanoerg": int(out1["value"]),
            "post_sweep_vault_reserve_nanoerg": int(out0["value"]),
        }

    # ------------------------------------------------------------------
    # V17 Multi-Bill Batch Dark-Pool Clearing Bank & COR Ring Signers
    # ------------------------------------------------------------------

    def _assert_v17_vault_input(self, vault_box: dict[str, Any]) -> tuple[bytes, list[int], bytes, bytes, bytes]:
        if not self.v17_vault_tree or not self.v17_dual_pins64:
            raise SigmaProverError("V17 Batch Dark-Pool Clearing Bank not configured on signer", error_code="E_V17_NOT_CONFIGURED")
        if str(vault_box.get("ergoTree", "")).lower() != self.v17_vault_tree:
            raise SigmaProverError("input box is not a canonical V17 Batch Dark-Pool Clearing Bank Vault", error_code="E_NOT_V17_VAULT")
        regs = _normalize_registers(vault_box.get("additionalRegisters"))
        keys99 = decode_sigma_coll_byte(regs["R4"].hex())
        if len(keys99) != 99 or keys99[33:66] != self.bank_hot_pubkey33 or keys99[66:99] != self.owner_treasury_pubkey33:
            raise SigmaProverError("V17 Vault R4 keys mismatch (bankHotPk or ownerTreasuryPk)", error_code="E_BAD_V17_R4")
        meta6 = decode_sigma_coll_long(regs["R5"].hex())
        if len(meta6) != 6:
            raise SigmaProverError("V17 Vault R5 must have 6 longs", error_code="E_BAD_V17_R5")
        c_liab33 = decode_sigma_group_element(regs["R6"].hex())
        r7_pins64 = decode_sigma_coll_byte(regs["R7"].hex())
        if r7_pins64 != self.v17_dual_pins64:
            raise SigmaProverError("V17 Vault R7 dual bill pin (V17||V14) mismatch", error_code="E_BAD_V17_R7")
        r8_avl32 = decode_sigma_coll_byte(regs["R8"].hex())
        if len(r8_avl32) != 32:
            raise SigmaProverError("V17 Vault R8 AVL+ digest must be 32 bytes", error_code="E_BAD_V17_R8")
        return keys99, meta6, c_liab33, r7_pins64, r8_avl32

    def _assert_v17_self_out_common(
        self,
        *,
        vault_box: dict[str, Any],
        out0: dict[str, Any],
        keys99: bytes,
        min_floor: int,
        sweep_buffer: int,
        max_bills: int,
        r7_pins64: bytes,
    ) -> tuple[list[int], bytes, bytes]:
        if str(out0["ergoTree"]).lower() != self.v17_vault_tree:
            raise SigmaProverError("OUTPUTS(0) must preserve V17 Vault script", error_code="E_VAULT_SCRIPT_TAMPER")
        if _norm_assets(out0) != _norm_assets(vault_box):
            raise SigmaProverError("OUTPUTS(0) must preserve V17 Vault singleton NFT", error_code="E_NFT_TAMPER")
        if int(out0["value"]) < min_floor:
            raise SigmaProverError("OUTPUTS(0) breaches V17 minReserveFloor", error_code="E_FLOOR_BREACH")
        o0_regs = _normalize_registers(out0.get("additionalRegisters"))
        if decode_sigma_coll_byte(o0_regs["R4"].hex()) != keys99:
            raise SigmaProverError("OUTPUTS(0) R4 immutable keys tampered", error_code="E_R4_TAMPER")
        if decode_sigma_coll_byte(o0_regs["R7"].hex()) != r7_pins64:
            raise SigmaProverError("OUTPUTS(0) R7 dual bill pins tampered", error_code="E_R7_TAMPER")
        out_avl32 = decode_sigma_coll_byte(o0_regs["R8"].hex())
        if len(out_avl32) != 32:
            raise SigmaProverError("OUTPUTS(0) R8 AVL+ digest must be 32 bytes", error_code="E_BAD_R8")
        out_meta = decode_sigma_coll_long(o0_regs["R5"].hex())
        if len(out_meta) != 6 or out_meta[:3] != [min_floor, sweep_buffer, max_bills]:
            raise SigmaProverError("OUTPUTS(0) R5 immutable floor/buffer/maxBills tampered", error_code="E_R5_TAMPER")
        out_liab33 = decode_sigma_group_element(o0_regs["R6"].hex())
        return out_meta, out_liab33, out_avl32

    def sign_v17_batch_underwrite(
        self,
        *,
        vault_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        delta_r_scalar: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V17 Action 0 signer: underwrites K >= 1 pinned V17 Batchable Bills in ONE TX (0 vault outflow)."""
        keys99, meta6, c_liab_in33, r7_pins64, _ = self._assert_v17_vault_input(vault_box)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled, btc_settled = meta6
        dr = int(delta_r_scalar) % N
        if not (1 <= dr < N):
            raise SigmaProverError("delta_r_scalar must be non-zero mod N", error_code="E_BAD_DELTA_R")
        dr_pt33 = encode_point(_point_mul(dr, G))

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(vault_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the V17 Clearing Bank Vault", error_code="E_VAULT_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(0) or ext.get("1") != ("07" + dr_pt33.hex()):
            raise SigmaProverError("V17 Action 0 extension #0/#1 mismatch", error_code="E_BAD_ACTION_EXT")

        outs = unsigned_tx["outputs"]
        out0 = outs[0]
        if int(out0["value"]) < int(vault_box["value"]):
            raise SigmaProverError("V17 Action 0 forbids ANY vault ERG outflow", error_code="E_OUTFLOW_FORBIDDEN")
        out_meta, c_liab_out33, _ = self._assert_v17_self_out_common(
            vault_box=vault_box, out0=out0, keys99=keys99,
            min_floor=min_floor, sweep_buffer=sweep_buffer, max_bills=max_bills, r7_pins64=r7_pins64,
        )
        batch_bills = [o for o in outs if blake2b256(bytes.fromhex(str(o["ergoTree"]))) == self.v17_bill_hash32]
        k = len(batch_bills)
        if k < 1 or active_bills + k > max_bills:
            raise SigmaProverError(f"invalid V17 batch underwrite bill count K={k}", error_code="E_BAD_BATCH_COUNT")
        if out_meta[3] != active_bills + k or out_meta[4] != total_settled or out_meta[5] != btc_settled:
            raise SigmaProverError("V17 Action 0 R5 counter invariant violated", error_code="E_R5_TAMPER")

        acc_pt = decode_point(c_liab_in33)
        for b in batch_bills:
            b_regs = _normalize_registers(b.get("additionalRegisters"))
            acc_pt = _point_add(acc_pt, decode_point(decode_sigma_group_element(b_regs["R6"].hex())))
        acc_pt = _point_add(acc_pt, decode_point(dr_pt33))
        if acc_pt is None or encode_point(acc_pt) != c_liab_out33:
            raise SigmaProverError("V17 batch homomorphic check C_liab_out == fold(C_liab, bills) * deltaR failed", error_code="E_HOMOMORPHIC_MISMATCH")

        msg = tx_bytes_to_sign(unsigned_tx)
        proof88 = prove_cand_dlog_sigma([dr.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([dr_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 0,
            "batch_size": k,
            "sigma_tree": "CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
        }

    def sign_v17_batch_settlement(
        self,
        *,
        vault_box: dict[str, Any],
        settled_bill_boxes: Sequence[dict[str, Any]],
        unsigned_tx: dict[str, Any],
        delta_r_scalar: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V17 Action 3 signer: atomically retires K >= 1 pinned V17 Batchable Bills in ONE TX."""
        keys99, meta6, c_liab_in33, r7_pins64, _ = self._assert_v17_vault_input(vault_box)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled, btc_settled = meta6
        k = len(settled_bill_boxes)
        if k < 1 or active_bills < k:
            raise SigmaProverError(f"invalid V17 batch settlement count K={k} vs active={active_bills}", error_code="E_BAD_BATCH_COUNT")
        dr = int(delta_r_scalar) % N
        if not (1 <= dr < N):
            raise SigmaProverError("delta_r_scalar must be non-zero mod N", error_code="E_BAD_DELTA_R")
        dr_pt33 = encode_point(_point_mul(dr, G))

        inputs = unsigned_tx["inputs"]
        vault_idx = next((i for i, inp in enumerate(inputs) if str(inp["boxId"]) == str(vault_box["boxId"])), -1)
        if vault_idx < 0:
            raise SigmaProverError("V17 Vault box missing from TX inputs", error_code="E_VAULT_NOT_IN_INPUTS")
        in_ids = {str(inp["boxId"]) for inp in inputs}
        for b in settled_bill_boxes:
            if str(b["boxId"]) not in in_ids:
                raise SigmaProverError("settled V17 bill missing from TX inputs", error_code="E_BILL_NOT_IN_INPUTS")
            if blake2b256(bytes.fromhex(str(b["ergoTree"]))) != self.v17_bill_hash32:
                raise SigmaProverError("settled input is not a pinned V17 Batchable Bill", error_code="E_NOT_V17_BILL")

        ext = inputs[vault_idx].get("extension") or {}
        if ext.get("0") != sigma_byte(3) or ext.get("1") != ("07" + dr_pt33.hex()):
            raise SigmaProverError("V17 Action 3 extension #0/#1 mismatch", error_code="E_BAD_ACTION_EXT")

        out0 = unsigned_tx["outputs"][0]
        if int(out0["value"]) < int(vault_box["value"]):
            raise SigmaProverError("V17 Action 3 forbids vault ERG outflow", error_code="E_OUTFLOW_FORBIDDEN")
        out_meta, c_liab_out33, _ = self._assert_v17_self_out_common(
            vault_box=vault_box, out0=out0, keys99=keys99,
            min_floor=min_floor, sweep_buffer=sweep_buffer, max_bills=max_bills, r7_pins64=r7_pins64,
        )
        if out_meta[3] != active_bills - k or out_meta[4] != total_settled + k or out_meta[5] != btc_settled:
            raise SigmaProverError("V17 Action 3 R5 batch counter transition violated", error_code="E_R5_TAMPER")

        acc_pt = decode_point(c_liab_out33)
        for b in settled_bill_boxes:
            b_regs = _normalize_registers(b.get("additionalRegisters"))
            acc_pt = _point_add(acc_pt, decode_point(decode_sigma_group_element(b_regs["R6"].hex())))
        acc_pt = _point_add(acc_pt, decode_point(dr_pt33))
        if acc_pt is None or encode_point(acc_pt) != c_liab_in33:
            raise SigmaProverError("V17 batch homomorphic subtraction C_liab_in == fold(outLiab, bills) * deltaR failed", error_code="E_HOMOMORPHIC_MISMATCH")

        msg = tx_bytes_to_sign(unsigned_tx)
        proof88 = prove_cand_dlog_sigma([dr.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([dr_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": vault_idx,
            "action": 3,
            "batch_size": k,
            "sigma_tree": "CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
        }

    def sign_v17_l1_treasury_sweep(
        self,
        *,
        vault_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        r_liab_scalar: int,
        disclosed_total_liabilities_nanoerg: int,
    ) -> dict[str, Any]:
        """Protocol-bounded V17 Action 4 signer: sweeps surplus STRICTLY to immutable OWNER_TREASURY_ADDRESS."""
        keys99, meta6, c_liab33, r7_pins64, _ = self._assert_v17_vault_input(vault_box)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled, btc_settled = meta6
        r_liab = int(r_liab_scalar) % N
        total_liab = int(disclosed_total_liabilities_nanoerg)
        if not (1 <= r_liab < N) or total_liab < 0:
            raise SigmaProverError("invalid r_liab_scalar or disclosed liabilities", error_code="E_BAD_SOLVENCY_PARAMS")
        r_liab_pt33 = encode_point(_point_mul(r_liab, G))
        lhs = _point_add(_point_mul(total_liab, H_POINT) if total_liab > 0 else None, _point_mul(r_liab, G))
        if lhs is None or encode_point(lhs) != c_liab33:
            raise SigmaProverError("C_liab != L*H + r_liab*G", error_code="E_SOLVENCY_OPENING_MISMATCH")

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(vault_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the V17 Clearing Bank Vault", error_code="E_VAULT_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(4) or ext.get("1") != ("07" + r_liab_pt33.hex()) or ext.get("2") != sigma_long(total_liab):
            raise SigmaProverError("V17 Action 4 extension #0/#1/#2 mismatch", error_code="E_BAD_ACTION_EXT")

        outs = unsigned_tx["outputs"]
        if len(outs) < 2 or len(outs) > 3:
            raise SigmaProverError("V17 Action 4 allows ONLY [Vault, OwnerTreasury, (MinerFee)] outputs", error_code="E_UNAUTHORIZED_OUTPUT")
        out0, out1 = outs[0], outs[1]
        out_meta, out_liab33, _ = self._assert_v17_self_out_common(
            vault_box=vault_box, out0=out0, keys99=keys99,
            min_floor=min_floor, sweep_buffer=sweep_buffer, max_bills=max_bills, r7_pins64=r7_pins64,
        )
        if out_meta[3] != active_bills or out_meta[4] != total_settled or out_meta[5] != btc_settled or out_liab33 != c_liab33:
            raise SigmaProverError("V17 Action 4 must preserve counters and C_liab", error_code="E_R5_R6_TAMPER")
        min_post_sweep = min_floor + sweep_buffer + total_liab
        if int(out0["value"]) < min_post_sweep:
            raise SigmaProverError(f"V17 Action 4 sweep breaches floor+buffer+liab ({out0['value']} < {min_post_sweep})", error_code="E_INSOLVENT_SWEEP")
        if str(out1["ergoTree"]).lower() != self.owner_treasury_ergo_tree_hex:
            raise SigmaProverError("V17 Action 4 OUTPUTS(1) MUST be locked to immutable OWNER_TREASURY_ADDRESS", error_code="E_TREASURY_HIJACK_BLOCKED")
        if int(out1["value"]) < 1_000_000:
            raise SigmaProverError("V17 Action 4 treasury payout must be >= 1,000,000 nanoERG", error_code="E_DUST_SWEEP")
        if len(outs) == 3:
            out2 = outs[2]
            if str(out2["ergoTree"]).lower() != ERGO_MINER_FEE_TREE_HEX.lower():
                raise SigmaProverError("V17 Action 4 OUTPUTS(2) MUST be canonical Ergo miner fee script", error_code="E_ROGUE_THIRD_OUTPUT")
            if int(out2["value"]) > 5_000_000:
                raise SigmaProverError("V17 Action 4 miner fee exceeds 0.005 ERG L1 cap", error_code="E_EXCESSIVE_MINER_FEE")

        msg = tx_bytes_to_sign(unsigned_tx)
        proof88 = prove_cand_dlog_sigma([r_liab.to_bytes(32, "big"), self._hot_sk32], msg)
        if not verify_cand_dlog_sigma([r_liab_pt33, self.bank_hot_pubkey33], msg, proof88):
            raise SigmaProverError("self-verification failed for CAND Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 4,
            "sigma_tree": "CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))",
            "proof_bytes_hex": proof88.hex(),
            "extension": dict(ext),
            "swept_to_owner_treasury_nanoerg": int(out1["value"]),
            "post_sweep_vault_reserve_nanoerg": int(out0["value"]),
        }

    def sign_v15_path2_cor_ring_factor(
        self,
        *,
        bill_box: dict[str, Any],
        unsigned_tx: dict[str, Any],
        bearer_stealth_secret32: bytes,
    ) -> dict[str, Any]:
        """Autonomous `V15Path2CORRingFactorer`: verifies V15/V17 Path 2 factoring invariants, locates
        `bankHotPk` inside the 4-member Acceptance House ring `R7`, and emits a consensus-exact 256B
        `CAND(COR(house0..3), ProveDlog(stealthPk))` proof hiding WHICH of the 4 houses endorsed!
        """
        tree_low = str(bill_box.get("ergoTree", "")).lower()
        allowed = {self.v15_bill_tree}
        if self.v17_bill_tree:
            allowed.add(self.v17_bill_tree)
        if tree_low not in allowed:
            raise SigmaProverError("bill_box is not a canonical V15 or V17 Dark-Pool Bill", error_code="E_NOT_DARK_BILL")

        from .ergo_mainnet import decode_sigma_coll_group_element

        b_regs = _normalize_registers(bill_box.get("additionalRegisters"))
        ring_pks = decode_sigma_coll_group_element(b_regs["R7"].hex())
        if len(ring_pks) != 4:
            raise SigmaProverError("dark bill R7 ring must contain exactly 4 Acceptance Houses", error_code="E_BAD_RING_SIZE")
        try:
            real_idx = ring_pks.index(self.bank_hot_pubkey33)
        except ValueError as exc:
            raise SigmaProverError("this node's bankHotPk is not a member of bill R7 house ring", error_code="E_NOT_IN_RING") from exc

        stealth_in = decode_sigma_group_element(b_regs["R5"].hex())
        pedersen_in = decode_sigma_group_element(b_regs["R6"].hex())
        salted_in = decode_sigma_coll_byte(b_regs["R8"].hex())

        in0 = unsigned_tx["inputs"][0]
        if str(in0["boxId"]) != str(bill_box["boxId"]):
            raise SigmaProverError("INPUTS(0) must be the factored Dark-Pool Bill", error_code="E_BILL_NOT_INPUT0")
        ext = in0.get("extension") or {}
        if ext.get("0") != sigma_byte(2):
            raise SigmaProverError("Path 2 anonymous ring factoring requires extension #0 == 0202", error_code="E_BAD_ACTION")

        out0 = unsigned_tx["outputs"][0]
        if str(out0["ergoTree"]).lower() != tree_low or int(out0["value"]) < int(bill_box["value"]):
            raise SigmaProverError("Path 2 OUTPUTS(0) must preserve bill script and value", error_code="E_BILL_TAMPER")
        o0_regs = _normalize_registers(out0.get("additionalRegisters"))
        if decode_sigma_group_element(o0_regs["R5"].hex()) == stealth_in:
            raise SigmaProverError("Path 2 factoring must rotate stealth R5 to new holder", error_code="E_STEALTH_NOT_ROTATED")
        if decode_sigma_group_element(o0_regs["R6"].hex()) != pedersen_in or decode_sigma_coll_byte(o0_regs["R8"].hex()) != salted_in:
            raise SigmaProverError("Path 2 factoring must preserve Pedersen C (R6) and salted spec (R8)", error_code="E_COMMITMENT_TAMPER")

        msg = tx_bytes_to_sign(unsigned_tx)
        proof256 = prove_cand_cor_dlog_sigma(real_idx, self._hot_sk32, ring_pks, bearer_stealth_secret32, msg)
        if not verify_cand_cor_dlog_sigma(ring_pks, stealth_in, msg, proof256):
            raise SigmaProverError("self-verification failed for CAND-COR Sigma proof", error_code="E_SIGMA_SELF_VERIFY")
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 2,
            "ring_size": 4,
            "anonymity_set": "1-of-4 Acceptance Houses (signer index cryptographically hidden on-chain)",
            "sigma_tree": "CAND(COR(ProveDlog(h0), ProveDlog(h1), ProveDlog(h2), ProveDlog(h3)), ProveDlog(stealthPk))",
            "proof_bytes_hex": proof256.hex(),
            "extension": dict(ext),
        }
