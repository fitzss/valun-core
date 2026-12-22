"""V20 vault and liquidation arithmetic. All amounts are integer nanoERG."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from importlib.resources import files

from .ergo_mainnet import decode_sigma_coll_group_element, decode_sigma_coll_long, decode_sigma_group_element
from .ergo_tx import sigma_coll_byte, sigma_coll_group_element, sigma_coll_long, sigma_group_element, vlq_encode
from .monetary_equilibrium import (
    DEFAULT_BORROWER_COLLATERAL_RATIO,
    DEFAULT_CPFP_FEE_RESERVE_NANOERG,
    DEFAULT_CRASH_BRAKE_DRAWDOWN,
    DEFAULT_DARK_COVER_SAFETY_BUFFER,
    DEFAULT_EQUILIBRIUM_POLICY,
    DEFAULT_GROSS_QUOTA_RATIO,
    DEFAULT_ISSUANCE_FEE_BASE_BPS,
    DEFAULT_ISSUANCE_FEE_CONVEX_BPS,
    DEFAULT_MIN_BILL_FACE_NANOERG,
    DEFAULT_MIN_BILL_FACE_RATIO,
    DEFAULT_OPTION_CLAUSE_BPS,
    DEFAULT_OPTION_FUNDING_COST_BPS,
    DEFAULT_RESERVE_RATIO,
    MonetaryEquilibriumPolicy,
    compute_min_bill_face_nanoerg,
    convex_issuance_fee_bps,
    validate_bill_underwriting_policy,
)
from .schnorr import N, _point_add, _point_mul, decode_point, encode_point, hedged_nonce_scalar
from .zk_privacy import H_POINT

V20_UNIT_NANOERG = 100_000
V20_MAX_FACE_NANOERG = ((1 << 24) - 1) * V20_UNIT_NANOERG
V20_OPTION_BOND_PER_BILL = V20_MAX_FACE_NANOERG // 50
V20_MIN_TOPUP_NANOERG = 100_000_000
V20_QUOTA_EPOCH_BLOCKS = 720
V20_OPTION_DEFER_BLOCKS = 5_040
V20_GRACE_BLOCKS = 2_160
V20_MAX_MATURITY = (1 << 31) - 1 - 2 * V20_GRACE_BLOCKS - V20_OPTION_DEFER_BLOCKS
V20_VAULT_LIMIT = 99_000_000_000_000_000
V20_PAD = 1_000_000
V20_MAX_LIVE_BILLS = 31
V20_CONTRACTS = (
    "v20_microkernel_vault.es",
    "v20_mod_underwrite_quota.es",
    "v20_mod_freeze_option.es",
    "v20_prorata_liquidation_pool.es",
    "v20_dark_bill.es",
)
V20_SURETY_SLOT3_CONTRACT = "v20_mod_predicate_claim.es"
V20_SURETY_PREDICATE_CONTRACTS = (
    "pred_agent_mandate_breach.es",
    "pred_btc_non_delivery.es",
    "pred_unpaid_bill.es",
    "pred_l2_equivocation.es",
    "pred_zktls_attested_breach.es",
    "pred_btc_l2_equivocation.es",
)
V20_SURETY_CONTRACTS = (V20_SURETY_SLOT3_CONTRACT, *V20_SURETY_PREDICATE_CONTRACTS)
V20_CREDIT_SLOT4_CONTRACT = "v20_credit_tier_verifier.es"
_HIGH_WEIGHT = (1 << 23) - 1


def _bounded(value: int, low: int, high: int, field: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{field} must be an integer in [{low}, {high}]")
    return value


def decompose_shifted_24(face_nanoerg: int) -> tuple[int, ...]:
    """Canonical MSB-first decomposition of face / UNIT - 1.

    The top weight is 2**23 - 1. At the one overlapping value choose high=1.
    """
    _bounded(face_nanoerg, V20_UNIT_NANOERG, V20_MAX_FACE_NANOERG, "face")
    units, remainder = divmod(face_nanoerg, V20_UNIT_NANOERG)
    if remainder:
        raise ValueError("face must be a multiple of UNIT")
    high = int(units - 1 >= _HIGH_WEIGHT)
    low = units - 1 - high * _HIGH_WEIGHT
    return (high, *((low >> i) & 1 for i in range(22, -1, -1)))


def verify_shifted_commitment(commitment: bytes, digits: Sequence[bytes], rho: bytes) -> bool:
    """Check the module's group equation. Digit OR proofs and rho knowledge
    must also be checked by the Sigma verifier before accepting issuance.
    """
    if len(digits) != 24:
        return False
    try:
        high, low, *rest = map(decode_point, digits)
        for point in rest:
            low = _point_add(_point_add(low, low), point)
        result = _point_add(low, _point_mul(_HIGH_WEIGHT, high))
        result = _point_add(result, _point_mul(V20_UNIT_NANOERG, H_POINT))
        return decode_point(commitment) == _point_add(result, decode_point(rho))
    except ValueError:
        return False


def verify_face_opening(commitment: bytes, face_nanoerg: int, blinding: int) -> bool:
    """Verify an admissible bill face and its Pedersen opening."""
    try:
        decompose_shifted_24(face_nanoerg)
        _bounded(blinding, 1, N - 1, "blinding")
        return decode_point(commitment) == _point_add(_point_mul(face_nanoerg, H_POINT), _point_mul(blinding))
    except ValueError:
        return False


@dataclass(frozen=True)
class RedemptionSolvencyWitness:
    """Only bits and rho go in the module extension. Keep both scalar fields private."""

    bits: tuple[bytes, ...]
    rho: bytes
    bit_scalars: tuple[int, ...] = field(repr=False)
    rho_scalar: int = field(repr=False)


def build_redemption_solvency_witness(
    remaining_liab_nanoerg: int,
    remaining_blinding_scalar: int,
    post_free_reserve_nanoerg: int,
    *,
    aux_rand: bytes | None = None,
) -> RedemptionSolvencyWitness:
    """Prove surplus in whole units for the small-vault path.

    The aggregate mask includes the original genesis mask and every surviving
    bill mask, reduced modulo N. Explicit auxiliary bytes are for test vectors.
    """
    debt = _bounded(remaining_liab_nanoerg, V20_UNIT_NANOERG, 31 * V20_MAX_FACE_NANOERG, "debt")
    mask = _bounded(remaining_blinding_scalar, 0, N - 1, "remaining mask")
    free = _bounded(post_free_reserve_nanoerg, 0, 31 * V20_MAX_FACE_NANOERG - 1, "free reserve")
    if debt % V20_UNIT_NANOERG or debt > free:
        raise ValueError("off-grid or insolvent residual liability")
    surplus = (free - debt) // V20_UNIT_NANOERG
    commitment = encode_point(_point_add(_point_mul(debt, H_POINT), _point_mul(mask)))
    message = debt.to_bytes(8, "big") + free.to_bytes(8, "big")
    unit = _point_mul(V20_UNIT_NANOERG, H_POINT)
    bits, scalars = [], []
    weighted = 0
    for shift in range(28, -1, -1):
        scalar = hedged_nonce_scalar(
            mask.to_bytes(32, "big"), commitment, message,
            domain=b"valun/v20/redemption/surplus/1", aux_rand=aux_rand, salt=bytes([shift]),
        )
        digit = unit if (surplus >> shift) & 1 else None
        bits.append(encode_point(_point_add(_point_mul(scalar), digit)))
        scalars.append(scalar)
        weighted = (2 * weighted + scalar) % N
    rho = (-mask - weighted) % N
    return RedemptionSolvencyWitness(tuple(bits), encode_point(_point_mul(rho)), tuple(scalars), rho)


def required_v20_sponsor_nanoerg(action: str, *, count: int = 1, live: int = 0) -> int:
    """Exact P2PK input value for a transaction without sponsor change."""
    _bounded(live, 0, 32, "live")
    _bounded(count, 1, 8 if action == "issue" else 1, "count")
    if action == "issue":
        _bounded(live + count, 1, V20_MAX_LIVE_BILLS, "next live")
        return (2 * count + 1) * V20_PAD
    if action == "freeze_option":
        return _bounded(live, 1, 32, "live") * V20_OPTION_BOND_PER_BILL + V20_PAD
    if action in ("freeze_timeout", "pair_clear", "retire"):
        return V20_PAD
    raise ValueError("unknown V20 sponsor action")


def _decode_sigma_coll_byte(hex_str: str) -> bytes:
    raw = bytes.fromhex(hex_str)
    if not raw or raw[0] != 0x0E:
        raise ValueError("expected Coll[Byte] Sigma constant")
    pos, length, shift = 1, 0, 0
    while True:
        if pos >= len(raw):
            raise ValueError("truncated Coll[Byte] VLQ length")
        b = raw[pos]
        pos += 1
        length |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
        if shift > 28:
            raise ValueError("Coll[Byte] length overflow")
    body = raw[pos:]
    if len(body) != length:
        raise ValueError("Coll[Byte] length mismatch")
    return body


def validate_v20_genesis(
    vault_box: dict,
    *,
    expected_module_hashes: Sequence[bytes] | None = None,
    expected_bill_hash: bytes | None = None,
    expected_pool_hash: bytes | None = None,
    genesis_blinding: int | None = None,
    allow_zero_quota: bool = False,
) -> dict[str, object]:
    """Fail-closed 5-slot V20 series-genesis validator (R7 = 160B, m(2) <= 31).

    Enforces every genesis invariant relied upon by `v20_microkernel_vault.es`:
    5 distinct 32-byte module digests in 160B R7 (Slots 0..4), valid floor/maturity/quota/live=0/gross=0,
    cold != hot with valid non-identity R4 points, 2 distinct tokens (1 NFT + 33 billAuth in vault;
    34th billAuth sits in Sidecar Slot 3 for surety series), and valid non-identity R6 = r0 * G.
    """
    value = _bounded(vault_box.get("value"), 2 * V20_PAD, V20_VAULT_LIMIT, "vault value")
    assets = vault_box.get("assets")
    if not isinstance(assets, Sequence) or len(assets) != 2:
        raise ValueError("V20 genesis vault requires exactly 2 assets (vaultNFT, billAuth)")
    nft_id = bytes.fromhex(str(assets[0]["tokenId"]))
    auth_id = bytes.fromhex(str(assets[1]["tokenId"]))
    if len(nft_id) != 32 or len(auth_id) != 32 or nft_id == auth_id:
        raise ValueError("V20 genesis token IDs must be distinct 32-byte digests")
    if assets[0].get("amount") != 1 or assets[1].get("amount") != 33:
        raise ValueError("V20 genesis token supplies must be (1 NFT, 33 billAuth)")

    regs = vault_box.get("additionalRegisters")
    if not isinstance(regs, dict) or set(regs) != {"R4", "R5", "R6", "R7", "R8", "R9"}:
        raise ValueError("V20 genesis vault requires exact registers R4..R9")

    keys = decode_sigma_coll_group_element(regs["R4"])
    if len(keys) != 3:
        raise ValueError("V20 genesis R4 must contain exactly 3 GroupElements (cold, hot, treasury)")
    for pt in keys:
        decode_point(pt)
    if keys[0] == keys[1]:
        raise ValueError("V20 genesis cold key and hot key must be distinct")

    meta = decode_sigma_coll_long(regs["R5"])
    if len(meta) != 6:
        raise ValueError("V20 genesis R5 must contain 6 Longs (floor, maturity, live, win_start, gross, quota)")
    floor, maturity, live, win_start, gross, quota = meta
    _bounded(floor, 2 * V20_PAD, value, "floor")
    _bounded(maturity, 1, V20_MAX_MATURITY, "maturity")
    _bounded(live, 0, 0, "genesis live")
    _bounded(win_start, 0, 2**31 - 1, "genesis win_start")
    _bounded(gross, 0, 0, "genesis gross")
    _bounded(quota, 0 if allow_zero_quota else 1, V20_MAX_LIVE_BILLS, "quota")

    r6_pt = decode_sigma_group_element(regs["R6"])
    decode_point(r6_pt)
    if genesis_blinding is not None:
        _bounded(genesis_blinding, 1, N - 1, "genesis_blinding")
        if r6_pt != encode_point(_point_mul(genesis_blinding)):
            raise ValueError("V20 genesis R6 does not match r0 * G")

    r7 = _decode_sigma_coll_byte(regs["R7"])
    r8 = _decode_sigma_coll_byte(regs["R8"])
    r9 = _decode_sigma_coll_byte(regs["R9"])
    if len(r7) != 160 or len(r8) != 32 or len(r9) != 32:
        raise ValueError("V20 genesis R7/R8/R9 must be 160/32/32 bytes")
    slots = (r7[:32], r7[32:64], r7[64:96], r7[96:128], r7[128:160])
    if len(set(slots)) != 5 or any(slot == bytes(32) for slot in slots):
        raise ValueError("V20 genesis R7 must pin 5 distinct non-zero 32-byte module hashes")
    if r8 == bytes(32) or r9 == bytes(32) or r8 == r9 or r8 in slots or r9 in slots:
        raise ValueError("V20 genesis R8/R9 digests must be distinct non-zero script hashes")
    if expected_module_hashes is not None:
        if len(expected_module_hashes) != 5 or tuple(expected_module_hashes) != slots:
            raise ValueError("V20 genesis R7 module hashes mismatch expected manifest pins")
    if expected_bill_hash is not None and r8 != expected_bill_hash:
        raise ValueError("V20 genesis R8 bill hash mismatch")
    if expected_pool_hash is not None and r9 != expected_pool_hash:
        raise ValueError("V20 genesis R9 pool hash mismatch")

    return {
        "ok": True,
        "value_nanoerg": value,
        "floor_nanoerg": floor,
        "maturity_height": maturity,
        "quota": quota,
        "max_live_bills": V20_MAX_LIVE_BILLS,
        "vault_nft_hex": nft_id.hex(),
        "bill_auth_hex": auth_id.hex(),
        "module_hashes_hex": [s.hex() for s in slots],
    }


def validate_surety_series_genesis(
    vault_box: dict,
    slot3_box: dict,
    *,
    minted_token_supplies: dict[str, int],
    expected_quorum_pk: bytes,
    expected_module_hashes: Sequence[bytes] | None = None,
    expected_bill_hash: bytes | None = None,
    expected_pool_hash: bytes | None = None,
    genesis_blinding: int | None = None,
    pure_surety: bool = False,
) -> dict[str, object]:
    """Fail-closed series-genesis verifier for 5-slot V20 + Sidecar Slot 3 surety vaults.

    Seals EIP-4 `BILL_AUTH` over-minting (must be strictly 34 total: 33 in vault, 1 in Slot 3),
    shadow Slot 3 injection, insert-only `AvlTree` flags (`0x01`), immutable `quorumPk` pinning,
    and optional `pure_surety` (`quota == 0`) mode preventing dark-bill co-issuance.
    """
    vault_info = validate_v20_genesis(
        vault_box,
        expected_module_hashes=expected_module_hashes,
        expected_bill_hash=expected_bill_hash,
        expected_pool_hash=expected_pool_hash,
        genesis_blinding=genesis_blinding,
        allow_zero_quota=True,
    )
    if pure_surety and vault_info["quota"] != 0:
        raise ValueError("pure surety vault requires genesis quota m(5) == 0")
    if not pure_surety and int(vault_info["quota"]) < 1:
        raise ValueError("hybrid surety vault requires genesis quota m(5) in [1, 31]")

    nft_hex = str(vault_info["vault_nft_hex"])
    auth_hex = str(vault_info["bill_auth_hex"])
    s_assets = slot3_box.get("assets")
    if not isinstance(s_assets, Sequence) or len(s_assets) != 1:
        raise ValueError("Sidecar Slot 3 genesis requires exactly 1 BILL_AUTH singleton token")
    if s_assets[0].get("tokenId") != auth_hex or s_assets[0].get("amount") != 1:
        raise ValueError("Sidecar Slot 3 token distribution must be (BILL_AUTH, 1)")
    if minted_token_supplies.get(nft_hex) != 1 or minted_token_supplies.get(auth_hex) != 34:
        raise ValueError("EIP-4 total minted supply must be strictly (1 VAULT_NFT, 34 BILL_AUTH)")
    if slot3_box.get("value") != 2 * V20_PAD:
        raise ValueError("Sidecar Slot 3 genesis value must be exactly 2,000,000 nanoERG")

    s_regs = slot3_box.get("additionalRegisters")
    if not isinstance(s_regs, dict) or set(s_regs) != {"R4", "R5", "R6", "R7"}:
        raise ValueError("Sidecar Slot 3 genesis requires exact registers R4..R7")
    if s_regs.get("R4") != sigma_coll_byte(bytes.fromhex(nft_hex)):
        raise ValueError("Sidecar Slot 3 R4 does not pin vault_nft_id")
    decode_point(expected_quorum_pk)
    if s_regs.get("R7") != sigma_group_element(expected_quorum_pk):
        raise ValueError("Sidecar Slot 3 R7 does not pin attested 2-of-3 FROST quorum_pk")
    avl_raw = bytes.fromhex(str(s_regs.get("R5", "")))
    if len(avl_raw) < 36 or avl_raw[0] != 0x64 or avl_raw[34] != 0x01:
        raise ValueError("Sidecar Slot 3 R5 must be insert-only AvlTree (treeFlags == 0x01)")
    st = decode_sigma_coll_long(s_regs["R6"])
    if len(st) != 3 or st[0] < 0 or st[1] != 0 or st[2] < V20_UNIT_NANOERG:
        raise ValueError("Sidecar Slot 3 R6 must be [lastDisputeH >= 0, epochPaid == 0, maxEpochCap >= 100000]")

    return {
        **vault_info,
        "pure_surety": pure_surety,
        "total_bill_auth_supply": 34,
        "quorum_pk_hex": expected_quorum_pk.hex(),
        "max_epoch_dispute_cap": st[2],
    }


def validate_credit_slot4_genesis(
    vault_box: dict,
    slot4_box: dict,
    *,
    expected_bureau_pk: bytes,
    expected_module_hashes: Sequence[bytes] | None = None,
    expected_bill_hash: bytes | None = None,
    expected_pool_hash: bytes | None = None,
    genesis_blinding: int | None = None,
) -> dict[str, object]:
    """Fail-closed series-genesis verifier for 5-slot V20 + Sidecar Slot 4 credit bureau boxes.

    Enforces `(BILL_AUTH, 1)` singleton token binding between Vault and Sidecar Slot 4
    (`V110-WB-CRIT-01`), Scorex `AvlTree` (`keyLength == 32`, `valueLengthOpt == None`),
    empty `R7..R9` (`V110-WB-MED-01`), and `2-of-3` FROST bureau public key pinning in `R6`.
    """
    vault_info = validate_v20_genesis(
        vault_box,
        expected_module_hashes=expected_module_hashes,
        expected_bill_hash=expected_bill_hash,
        expected_pool_hash=expected_pool_hash,
        genesis_blinding=genesis_blinding,
    )
    auth_hex = str(vault_info["bill_auth_hex"])
    s_assets = slot4_box.get("assets")
    if not isinstance(s_assets, Sequence) or len(s_assets) != 1:
        raise ValueError("Sidecar Slot 4 genesis requires exactly 1 BILL_AUTH singleton token")
    if s_assets[0].get("tokenId") != auth_hex or s_assets[0].get("amount") != 1:
        raise ValueError("Sidecar Slot 4 token distribution must be (BILL_AUTH, 1)")
    val = _bounded(slot4_box.get("value"), 2 * V20_PAD, V20_VAULT_LIMIT, "slot4 value")
    s_regs = slot4_box.get("additionalRegisters")
    if not isinstance(s_regs, dict) or set(s_regs) != {"R4", "R5", "R6"}:
        raise ValueError("Sidecar Slot 4 genesis requires exact registers R4..R6 (R7..R9 empty)")
    avl_raw = bytes.fromhex(str(s_regs.get("R4", "")))
    if len(avl_raw) != 37 or avl_raw[0] != 0x64 or avl_raw[34] != 0x07 or avl_raw[35] != 0x20 or avl_raw[36] != 0x00:
        raise ValueError("Sidecar Slot 4 R4 must be AvlTree(flags=0x07, keyLength=32, valueLengthOpt=None)")
    decode_point(expected_bureau_pk)
    if s_regs.get("R6") != sigma_group_element(expected_bureau_pk):
        raise ValueError("Sidecar Slot 4 R6 does not pin attested 2-of-3 FROST bureau_pk")
    return {
        **vault_info,
        "slot4_value_nanoerg": val,
        "bureau_pk_hex": expected_bureau_pk.hex(),
    }


def quota_transition(
    height: int, win_start: int, gross: int, quota: int, live: int, delta: int
) -> tuple[int, int, int]:
    """Return (cooldown start, gross, live). Each issuance restarts the cooldown."""
    _bounded(height, 0, 2**31 - 1, "height")
    _bounded(win_start, 0, height, "win_start")
    _bounded(quota, 1, 32, "quota")
    _bounded(gross, 0, quota, "gross")
    _bounded(live, 0, 32, "live")
    _bounded(delta, -1, 8, "delta")
    if delta == -1:
        _bounded(live - 1, 0, 31, "next live")
        return win_start, gross, live - 1
    _bounded(delta, 1, 8, "batch size")
    _bounded(live + delta, 1, V20_MAX_LIVE_BILLS, "next live")
    reset = gross == 0 or height >= win_start + V20_QUOTA_EPOCH_BLOCKS
    issued = (0 if reset else gross) + delta
    return height, _bounded(issued, 1, quota, "gross"), live + delta


def freeze_terms(height: int, maturity: int, live: int) -> tuple[int, int, int]:
    """Return (open, option bit, required external bond) for sidecar 1."""
    _bounded(maturity, 1, V20_MAX_MATURITY, "maturity")
    _bounded(height, maturity, 2**31 - 1 - V20_GRACE_BLOCKS, "height")
    _bounded(live, 1, 32, "live")
    due = maturity + V20_GRACE_BLOCKS
    if height < due:
        return due + V20_OPTION_DEFER_BLOCKS, 1, live * V20_OPTION_BOND_PER_BILL
    return height, 0, 0


def pool_register_count_offset(value: int, creation_height: int, tree_bytes: int = 1548) -> int:
    """Zero-based offset after value, tree, height, token count and two 33-byte pairs."""
    _bounded(value, 0, 2**63 - 1, "value")
    _bounded(creation_height, 0, 2**31 - 1, "creation height")
    _bounded(tree_bytes, 1, 4096, "tree bytes")
    return len(vlq_encode(value)) + tree_bytes + len(vlq_encode(creation_height)) + 1 + 2 * 33


def compute_selgin_prorata_payouts(
    faces: Sequence[int], pool_value: int, floor: int, option: bool | int = False
) -> tuple[int, ...]:
    """Holder outputs in registration order, including pad and senior coupon.

    pool_value is the full pool box value. Treasury receives its unspent balance,
    including any rounding dust. The fee comes from the separate sponsor.
    """
    faces = tuple(faces)
    _bounded(len(faces), 0, 32, "claim count")
    _bounded(floor, 2 * V20_PAD, V20_VAULT_LIMIT, "floor")
    _bounded(pool_value, floor, 10**17 + len(faces) * V20_PAD, "pool value")
    if type(option) not in (bool, int) or option not in (0, 1):
        raise ValueError("invalid option bit")
    for v in faces:
        decompose_shifted_24(v)
    liability = sum(faces)
    available = pool_value - floor - len(faces) * V20_PAD - option * (liability // 50)
    if available < 0:
        raise ValueError("insufficient reserve for senior payments")
    principal = min(available, liability)
    return tuple(V20_PAD + option * (v // 50) + principal * v // liability for v in faces)


def _load_verified_manifest_subset(contract_names: Sequence[str], label: str) -> dict[str, dict]:
    data = files("valun_core").joinpath("package_data")
    manifest = json.loads(data.joinpath("COMPILED_MANIFEST.json").read_bytes())
    entries = {name: manifest["contracts"][name] for name in contract_names}
    for name, entry in entries.items():
        tree = bytes.fromhex(entry["ergo_tree_hex"])
        source = data.joinpath(name).read_bytes()
        if (
            entry["file"] != name
            or len(tree) != entry["ergo_tree_bytes"]
            or hashlib.blake2b(tree, digest_size=32).hexdigest() != entry["ergo_tree_blake2b256"]
            or hashlib.sha256(source).hexdigest() != entry["source_sha256"]
        ):
            raise ValueError(f"inconsistent {label} metadata for {name}")
    return entries


def load_v20_covenant_metadata() -> dict[str, dict]:
    """Read the five V20 manifest entries and cross-check source and tree digests."""
    return _load_verified_manifest_subset(V20_CONTRACTS, "V20")


def load_v20_surety_metadata() -> dict[str, dict]:
    """Read Sidecar Slot 3 + all 6 pluggable predicate manifest entries and verify digests."""
    return _load_verified_manifest_subset(V20_SURETY_CONTRACTS, "V20 surety")


def load_v20_all_covenant_metadata() -> dict[str, dict]:
    """Read core V20 + Sidecar Slot 2 + Sidecar Slot 3 + all 6 predicates + Sidecar Slot 4 and verify digests."""
    return _load_verified_manifest_subset(
        (*V20_CONTRACTS, "v20_pair_clear.es", *V20_SURETY_CONTRACTS, V20_CREDIT_SLOT4_CONTRACT),
        "V20 full",
    )
