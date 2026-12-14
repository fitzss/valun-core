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
import os
from typing import Any, Sequence

from .cbor import blake2b256
from .ergo_mainnet import (
    ERGO_MINER_FEE_TREE_HEX,
    decode_sigma_coll_byte,
    decode_sigma_coll_long,
    decode_sigma_group_element,
)
from .ergo_tx import sigma_byte, sigma_long, vlq_encode
from .schnorr import G, N, P, _point_add, _point_mul, decode_point, encode_point, validate_pubkey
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


def _rand_scalar() -> int:
    while True:
        s = int.from_bytes(os.urandom(32), "big") % N
        if 1 <= s < N:
            return s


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


def prove_dlog_sigma(secret_bytes32: bytes, message: bytes, *, nonce_scalar: int | None = None) -> bytes:
    """Produce a consensus-exact 56-byte Ergo L1 `ProveDlog` Sigma proof (`24B e || 32B z`)."""
    if len(secret_bytes32) != 32:
        raise SigmaProverError("secret_bytes32 must be 32 bytes", error_code="E_BAD_SECRET")
    x = int.from_bytes(secret_bytes32, "big")
    if not (1 <= x < N):
        raise SigmaProverError("secret scalar out of secp256k1 range", error_code="E_BAD_SECRET")

    pk33 = encode_point(_point_mul(x, G))
    r = _rand_scalar() if nonce_scalar is None else (int(nonce_scalar) % N)
    if r == 0:
        raise SigmaProverError("nonce scalar must be non-zero", error_code="E_BAD_NONCE")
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
    nonces: Sequence[int] | None = None,
) -> bytes:
    """Produce a consensus-exact `(24 + 32*k)`-byte Ergo L1 `CAND(ProveDlog(pk_0), ...)` Sigma proof."""
    if len(secrets_bytes32) < 2:
        raise SigmaProverError("CAND requires at least 2 ProveDlog children", error_code="E_BAD_CAND")
    xs: list[int] = []
    rs: list[int] = []
    leaves: list[bytes] = []

    for idx, sb in enumerate(secrets_bytes32):
        if len(sb) != 32:
            raise SigmaProverError(f"secret[{idx}] must be 32 bytes", error_code="E_BAD_SECRET")
        x = int.from_bytes(sb, "big")
        if not (1 <= x < N):
            raise SigmaProverError(f"secret[{idx}] out of secp256k1 range", error_code="E_BAD_SECRET")
        r = _rand_scalar() if nonces is None else (int(nonces[idx]) % N)
        if r == 0:
            raise SigmaProverError(f"nonce[{idx}] must be non-zero", error_code="E_BAD_NONCE")
        pk33 = encode_point(_point_mul(x, G))
        a33 = encode_point(_point_mul(r, G))
        xs.append(x)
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
    r = _rand_scalar()
    a33 = encode_point(_point_mul(r, g_pt))
    b33 = encode_point(_point_mul(r, h_pt))
    fs = _fs_leaf(_ergo_prop_prove_dht(g33, h33, u33, v33), a33 + b33)
    e_bytes = blake2b256(fs + message)[:SOUNDNESS_BYTES]
    e = int.from_bytes(e_bytes, "big")
    z = (r + e * x) % N
    return e_bytes + z.to_bytes(32, "big")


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
        assert verify_cand_dlog_sigma([dr_pt33, self.bank_hot_pubkey33], msg, proof88)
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
        assert verify_cand_dlog_sigma([r_liab_pt33, self.bank_hot_pubkey33], msg, proof88)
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
        assert verify_dlog_sigma(self.bank_hot_pubkey33, msg, proof56)
        return {
            "tx_id": blake2b256(msg).hex(),
            "input_index": 0,
            "action": 3,
            "sigma_tree": "ProveDlog(bankHotPk)",
            "proof_bytes_hex": proof56.hex(),
            "extension": dict(ext),
        }
