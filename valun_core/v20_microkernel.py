"""V20 vault and liquidation arithmetic. All amounts are integer nanoERG."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from importlib.resources import files

from .ergo_tx import vlq_encode
from .schnorr import N, _point_add, _point_mul, decode_point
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
V20_CONTRACTS = (
    "v20_microkernel_vault.es",
    "v20_mod_underwrite_quota.es",
    "v20_mod_freeze_option.es",
    "v20_prorata_liquidation_pool.es",
    "v20_dark_bill.es",
)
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


def quota_transition(
    height: int, epoch: int, gross: int, quota: int, live: int, delta: int
) -> tuple[int, int, int]:
    """Return (epoch, gross, live) after issuing 1..8 or redeeming one (-1)."""
    _bounded(height, 0, 2**31 - 1, "height")
    now = height // V20_QUOTA_EPOCH_BLOCKS
    _bounded(epoch, 0, now, "epoch")
    _bounded(quota, 1, 32, "quota")
    _bounded(gross, 0, quota, "gross")
    _bounded(live, 0, 32, "live")
    _bounded(delta, -1, 8, "delta")
    _bounded(live + delta, 0, 32, "next live")
    if delta == -1:
        return epoch, gross, live - 1
    _bounded(delta, 1, 8, "batch size")
    issued = (gross if now == epoch else 0) + delta
    return now, _bounded(issued, 1, quota, "gross"), live + delta


def freeze_terms(height: int, maturity: int, live: int) -> tuple[int, int, int]:
    """Return (open, option bit, required external bond) for sidecar 1."""
    _bounded(maturity, 1, V20_MAX_MATURITY, "maturity")
    _bounded(height, maturity, 2**31 - 1 - V20_GRACE_BLOCKS, "height")
    _bounded(live, 1, 32, "live")
    due = maturity + V20_GRACE_BLOCKS
    if height < due:
        return due + V20_OPTION_DEFER_BLOCKS, 1, live * V20_OPTION_BOND_PER_BILL
    return height, 0, 0


def pool_register_count_offset(value: int, creation_height: int, tree_bytes: int = 1128) -> int:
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


def load_v20_covenant_metadata() -> dict[str, dict]:
    """Read the five V20 manifest entries and cross-check source and tree digests."""
    data = files("valun_core").joinpath("package_data")
    manifest = json.loads(data.joinpath("COMPILED_MANIFEST.json").read_bytes())
    entries = {name: manifest["contracts"][name] for name in V20_CONTRACTS}
    for name, entry in entries.items():
        tree = bytes.fromhex(entry["ergo_tree_hex"])
        source = data.joinpath(name).read_bytes()
        if (
            entry["file"] != name
            or len(tree) != entry["ergo_tree_bytes"]
            or hashlib.blake2b(tree, digest_size=32).hexdigest() != entry["ergo_tree_blake2b256"]
            or hashlib.sha256(source).hexdigest() != entry["source_sha256"]
        ):
            raise ValueError(f"inconsistent V20 metadata for {name}")
    return entries
