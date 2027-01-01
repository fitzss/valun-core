"""Immutable Owner Treasury Routing, Operating Float Management & Deterministic Sweep Engine.

Two-Tier Autonomous Capital Architecture (Zero Runtime Dependencies, Exact Integer NanoERG):
  1. Hot Operating Float (`OPERATING_HOT_WALLET_ADDRESS`):
     Retains a hard floor of `0.1000 ERG` (`100_000_000 nanoERG`) in liquid pure-ERG UTXOs so
     autonomous mainnet operations (miner fees, covenant transitions, vault management) never
     sweep themselves dry. Protected sovereign assets (Tracker Singleton NFT + V12/V15 Vault NFTs)
     are unconditionally excluded from sweep UTXO selection.
  2. Immutable Owner Treasury (`OWNER_TREASURY_ADDRESS`):
     Hard-locked to `9gbECjw7whGSfskdZyaHN42Qh7JMs3muXUozg6BW4kNXGR2Ghe4` (Base58 + Blake2b-256
     checksum + secp256k1 point validated at import time; dynamic env/API overrides fail closed!).
     - High-Water-Mark Surplus Sweep: whenever liquid pure-ERG exceeds
       `OPERATING_FLOAT_FLOOR_NANOERG + MIN_SWEEP_SURPLUS_NANOERG + fee` (`0.1510 ERG`), sweeps
       `100%` of the surplus above `0.1000 ERG` (plus any accrued non-protected reward tokens)
       directly to `OWNER_TREASURY_ADDRESS`.
     - Realized Settlement Fee Split: `70%` (`7000 bps`) of realized underwriting/discount/clearing
       fees route to `OWNER_TREASURY_ADDRESS` and `30%` replenish the hot operating float until
       the `0.1000 ERG` floor is met, after which `100%` routes to `OWNER_TREASURY_ADDRESS`.
  3. Live Mainnet Dust-Test Precondition:
     Automated high-water-mark sweeps remain gated (`auto_sweep_armed = False`) until a confirmed
     on-chain Mainnet dust-test payout to `OWNER_TREASURY_ADDRESS` is recorded in the append-only
     audit log (`TREASURY_PAYOUT_LOG.jsonl`).
"""

from __future__ import annotations

import importlib.resources
import json
import os
import pathlib
import time
from dataclasses import dataclass
from typing import Any, Final

from .ergo_mainnet import (
    ERGO_EXPLORER_WEB,
    ErgoMainnetClient,
    ErgoMainnetError,
    MIN_CHANGE_BOX_NANOERG,
    decode_mainnet_p2pk_address,
)
from .ergo_tx import DEFAULT_TX_FEE_NANOERG, ERGO_MINER_FEE_TREE_HEX, p2pk_ergo_tree_hex

# ---------------------------------------------------------------------------
# Immutable Canonical Treasury & Operating Float Constants
# ---------------------------------------------------------------------------

OWNER_TREASURY_ADDRESS: Final[str] = "9gbECjw7whGSfskdZyaHN42Qh7JMs3muXUozg6BW4kNXGR2Ghe4"
OWNER_TREASURY_PUBKEY_HEX: Final[str] = "0310da9d25cd26bdc18da3be5d3b6e4eae1ce3eab0f53d7eace08c7c889133e9c8"
OWNER_TREASURY_ERGO_TREE_HEX: Final[str] = "0008cd0310da9d25cd26bdc18da3be5d3b6e4eae1ce3eab0f53d7eace08c7c889133e9c8"

OPERATING_HOT_WALLET_ADDRESS: Final[str] = "9gFVoSfmFMtiXPG7aR8xoRwwkDCjKVYt3oqMiJtuD2nZFhFxnxn"
OPERATING_HOT_WALLET_PUBKEY_HEX: Final[str] = "02e40d5acf7e0931a345768e2b08b8b12b62880f140dbbc9620e0e52d187e54e45"

# Two-tier capital thresholds (exact integer nanoERG, zero float)
OPERATING_FLOAT_FLOOR_NANOERG: Final[int] = 100_000_000  # 0.1000 ERG hard retained operating float
MIN_SWEEP_SURPLUS_NANOERG: Final[int] = 50_000_000  # 0.0500 ERG min batch size to sweep
SWEEP_TX_FEE_NANOERG: Final[int] = DEFAULT_TX_FEE_NANOERG  # 0.0010 ERG standard Ergo Mainnet fee
HIGH_WATER_TRIGGER_NANOERG: Final[int] = (
    OPERATING_FLOAT_FLOOR_NANOERG + MIN_SWEEP_SURPLUS_NANOERG + SWEEP_TX_FEE_NANOERG
)  # 0.1510 ERG triggers deterministic surplus sweep back down to 0.1000 ERG float
HARD_MAX_SINGLE_SWEEP_NANOERG: Final[int] = 50_000_000_000  # 50.0 ERG hard single-tx safety cap
HARD_MAX_DUST_TEST_NANOERG: Final[int] = 10_000_000  # 0.0100 ERG max live dust test payout
MIN_POST_DUST_FLOAT_NANOERG: Final[int] = 5_000_000  # 0.0050 ERG min liquid float after dust test

# Realized settlement fee split (below operating floor: 70% owner / 30% float; above floor: 100% owner)
OWNER_FEE_SPLIT_BPS: Final[int] = 7000
FLOAT_REPLENISH_BPS: Final[int] = 3000

# Sovereign / Vault NFTs that MUST NEVER be selected or swept from hot wallet (T4-07)
PROTECTED_TOKEN_IDS: Final[frozenset[str]] = frozenset({
    "84a9d858fb4625e263b4ae9a74a0ad3ce53a07b30ee42ed2d30ad86992c7f343",  # Fitz Mainnet Tracker Singleton NFT
    "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16",  # Live Mainnet V15/V16/V17 Dark Bank Singleton NFT
    "b1f74927ce57608fb525e1a7d4152c4c13584875dca5d469ccc374ef7f612b9c",  # Live Mainnet V12 Autonomous Bank Vault NFT
    "18ebfc4778bddb89f8abcd180fb3c1d355bffb69ce0c9509f5b4d6c8a8d00e1f",  # Live Mainnet BitcoinHeaderRelay Singleton NFT
})

# Explicit allowlist of verified valuable mainnet collateral tokens eligible to trigger standalone
# reward-token sweeps (T4-07: blocks worthless dust spam-token hot-float fee drain!)
SWEEPABLE_REWARD_TOKEN_IDS: Final[frozenset[str]] = frozenset({
    "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0",  # rsBTC
    "a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669",  # USE
    "03faf2cb329f2e90d6d23b58d91bbb6c046aa143261cc21f52fbe2824bfcbf04",  # SigUSD
})

PAYOUT_LOG_SCHEMA: Final[str] = "valun-treasury-payout-entry/1"


class TreasurySecurityError(ValueError):
    """Raised on treasury address tampering, override attempts, or spend-invariant violations."""

    def __init__(self, message: str, error_code: str = "E_TREASURY_SECURITY") -> None:
        super().__init__(message)
        self.error_code = error_code


_MAX_I64: Final[int] = (1 << 63) - 1


def _require_treasury_int(
    val: Any,
    *,
    min_val: int,
    max_val: int = _MAX_I64,
    name: str,
    error_code: str,
) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise TreasurySecurityError(f"{name} must be an exact integer (not {type(val).__name__})", error_code=error_code)
    if val < min_val or val > max_val:
        raise TreasurySecurityError(
            f"{name}={val} outside allowed range [{min_val}, {max_val}]",
            error_code=error_code,
        )
    return val


def _parse_utxo_quantity(val: Any, *, name: str, error_code: str) -> int:
    """Parse an Ergo UTXO nanoERG or token quantity (exact positive int or canonical ASCII digit string)."""
    if isinstance(val, bool):
        raise TreasurySecurityError(f"{name} cannot be a boolean", error_code=error_code)
    if isinstance(val, int):
        parsed = val
    elif isinstance(val, str):
        s = val.strip()
        if not s or not (s.isascii() and s.isdigit()):
            raise TreasurySecurityError(f"{name} string must be canonical ASCII digits: {val!r}", error_code=error_code)
        parsed = int(s)
    else:
        raise TreasurySecurityError(f"{name} must be int or digit string, got {type(val).__name__}", error_code=error_code)
    if parsed < 1 or parsed > _MAX_I64:
        raise TreasurySecurityError(
            f"{name}={parsed} must be in [1, 2^63-1]",
            error_code=error_code,
        )
    return parsed


def _normalize_hex32_token(raw_id: Any, *, name: str, error_code: str) -> str:
    if not isinstance(raw_id, str):
        raise TreasurySecurityError(f"{name} must be a 64-char hex string", error_code=error_code)
    s = raw_id.strip().lower()
    if len(s) != 64:
        raise TreasurySecurityError(f"{name} must be 64 hex chars", error_code=error_code)
    try:
        raw = bytes.fromhex(s)
    except ValueError as exc:
        raise TreasurySecurityError(f"{name} is not valid hex", error_code=error_code) from exc
    if len(raw) != 32:
        raise TreasurySecurityError(f"{name} must be 32 bytes", error_code=error_code)
    return s


# ---------------------------------------------------------------------------
# Cryptographic Validation & Immutable Lock
# ---------------------------------------------------------------------------


def validate_owner_treasury_address(address: str | None = None) -> dict[str, Any]:
    """Validate Base58 + Blake2b-256 checksum + Mainnet P2PK (0x01) + secp256k1 curve point,
    and enforce strict immutability against dynamic env or argument overrides.
    """
    # Fail closed if any process environment variable tries to hijack OWNER_TREASURY_ADDRESS.
    for env_key in ("OWNER_TREASURY_ADDRESS", "VALUN_OWNER_TREASURY_ADDRESS"):
        env_val = os.environ.get(env_key)
        if env_val is not None and env_val.strip() != OWNER_TREASURY_ADDRESS:
            raise TreasurySecurityError(
                f"immutable OWNER_TREASURY_ADDRESS cannot be overridden via {env_key}",
                error_code="E_TREASURY_OVERRIDE_BLOCKED",
            )

    candidate = OWNER_TREASURY_ADDRESS if address is None else str(address).strip()
    if candidate != OWNER_TREASURY_ADDRESS:
        raise TreasurySecurityError(
            "destination address does not match immutable OWNER_TREASURY_ADDRESS",
            error_code="E_TREASURY_DESTINATION_MISMATCH",
        )

    try:
        pk33 = decode_mainnet_p2pk_address(candidate)
    except ErgoMainnetError as exc:
        raise TreasurySecurityError(str(exc), error_code=exc.error_code) from exc

    ergo_tree = p2pk_ergo_tree_hex(pk33)
    if pk33.hex() != OWNER_TREASURY_PUBKEY_HEX or ergo_tree != OWNER_TREASURY_ERGO_TREE_HEX:
        raise TreasurySecurityError(
            "decoded pubkey/ErgoTree does not match pinned canonical OWNER_TREASURY_ADDRESS",
            error_code="E_TREASURY_PIN_MISMATCH",
        )

    return {
        "valid": True,
        "immutable": True,
        "network": "ergo-mainnet",
        "address_type": "P2PK (0x01)",
        "checksum_algorithm": "blake2b256[:4]",
        "owner_treasury_address": OWNER_TREASURY_ADDRESS,
        "owner_treasury_pubkey_hex": pk33.hex(),
        "owner_treasury_ergo_tree_hex": ergo_tree,
        "explorer_url": f"{ERGO_EXPLORER_WEB}/addresses/{OWNER_TREASURY_ADDRESS}",
    }


# Validate canonical address unconditionally at module import time.
_IMPORT_VALIDATION = validate_owner_treasury_address(OWNER_TREASURY_ADDRESS)


def _normalize_eip12_registers(raw_regs: Any) -> dict[str, str]:
    if not isinstance(raw_regs, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in raw_regs.items():
        if isinstance(v, dict):
            sv = v.get("serializedValue")
            if isinstance(sv, str):
                out[str(k)] = sv
        elif isinstance(v, str):
            out[str(k)] = v
    return out


# ---------------------------------------------------------------------------
# Audit Log Persistence (Append-Only JSONL)
# ---------------------------------------------------------------------------


def _default_payout_log_paths() -> list[pathlib.Path]:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    return [
        repo_root / "contracts" / "TREASURY_PAYOUT_LOG.jsonl",
        pathlib.Path(__file__).resolve().parent / "package_data" / "TREASURY_PAYOUT_LOG.jsonl",
    ]


def load_payout_log(log_path: str | pathlib.Path | None = None) -> list[dict[str, Any]]:
    """Load verified treasury payout audit entries from disk or bundled package_data."""
    raw_lines: list[str] = []
    if log_path is not None:
        p = pathlib.Path(log_path)
        if p.exists():
            raw_lines = p.read_text(encoding="utf-8").splitlines()
    else:
        loaded = False
        for candidate in _default_payout_log_paths():
            if candidate.exists():
                raw_lines = candidate.read_text(encoding="utf-8").splitlines()
                loaded = True
                break
        if not loaded:
            try:
                res = importlib.resources.files("valun_core").joinpath("package_data").joinpath("TREASURY_PAYOUT_LOG.jsonl")
                if res.is_file():
                    raw_lines = res.read_text(encoding="utf-8").splitlines()
            except Exception:
                raw_lines = []

    entries: list[dict[str, Any]] = []
    for line in raw_lines:
        s = line.strip()
        if not s:
            continue
        obj = json.loads(s)
        if isinstance(obj, dict):
            entries.append(obj)
    return entries


def append_payout_log_entry(
    entry: dict[str, Any],
    *,
    log_path: str | pathlib.Path | None = None,
    sync_package_data: bool = True,
) -> dict[str, Any]:
    """Validate and append a confirmed payout record to the append-only JSONL audit log."""
    validate_owner_treasury_address(str(entry.get("to_address") or ""))
    tx_id = _normalize_hex32_token(entry.get("tx_id"), name="tx_id", error_code="E_BAD_TX_ID")
    amount = _require_treasury_int(
        entry.get("amount_nanoerg"),
        min_val=MIN_CHANGE_BOX_NANOERG,
        name="amount_nanoerg",
        error_code="E_BAD_AMOUNT",
    )
    inc_height = _require_treasury_int(
        entry.get("inclusion_height", 0),
        min_val=0,
        name="inclusion_height",
        error_code="E_BAD_HEIGHT",
    )
    fee_val = _require_treasury_int(
        entry.get("fee_nanoerg", SWEEP_TX_FEE_NANOERG),
        min_val=0,
        name="fee_nanoerg",
        error_code="E_BAD_FEE",
    )
    rem_float = _require_treasury_int(
        entry.get("remaining_float_nanoerg", 0),
        min_val=0,
        name="remaining_float_nanoerg",
        error_code="E_BAD_FLOAT",
    )
    verified_flag = entry.get("verified_onchain", False)
    if not isinstance(verified_flag, bool):
        raise TreasurySecurityError("verified_onchain must be a boolean", error_code="E_BAD_VERIFIED_FLAG")
    kind = str(entry.get("kind") or "high_water_sweep").strip()
    if kind not in ("dust_test", "high_water_sweep", "fee_split", "v16_l1_enforced_sweep", "v17_keeper_l1_sweep", "v14_v17_btc_spv_clearing", "v14b_self_subsidized_relay_bounty"):
        raise TreasurySecurityError(f"invalid payout kind: {kind}", error_code="E_BAD_KIND")

    canonical = {
        "schema": PAYOUT_LOG_SCHEMA,
        "timestamp_utc": str(entry.get("timestamp_utc") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        "kind": kind,
        "network": "ergo-mainnet",
        "tx_id": tx_id,
        "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{tx_id}",
        "inclusion_height": inc_height,
        "block_id": str(entry.get("block_id") or ""),
        "from_address": str(entry.get("from_address") or OPERATING_HOT_WALLET_ADDRESS),
        "to_address": OWNER_TREASURY_ADDRESS,
        "amount_nanoerg": amount,
        "tokens_swept": list(entry.get("tokens_swept") or []),
        "fee_nanoerg": fee_val,
        "remaining_float_nanoerg": rem_float,
        "verified_onchain": verified_flag,
    }
    line = json.dumps(canonical, sort_keys=True) + "\n"

    targets: list[pathlib.Path]
    if log_path is not None:
        targets = [pathlib.Path(log_path)]
    else:
        paths = _default_payout_log_paths()
        targets = paths if sync_package_data else [paths[0]]

    for target in targets:
        target.parent.mkdir(parents=True, exist_ok=True)
        existing_ids = {str(e.get("tx_id")) for e in load_payout_log(target)}
        if tx_id not in existing_ids:
            with target.open("a", encoding="utf-8") as fh:
                fh.write(line)
    return canonical


def get_verified_dust_test(entries: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """Return the first confirmed on-chain Mainnet dust-test entry to OWNER_TREASURY_ADDRESS."""
    rows = entries if entries is not None else load_payout_log()
    for row in rows:
        if (
            row.get("kind") == "dust_test"
            and row.get("to_address") == OWNER_TREASURY_ADDRESS
            and row.get("verified_onchain") is True
            and int(row.get("inclusion_height", 0)) > 0
            and len(str(row.get("tx_id") or "")) == 64
        ):
            return row
    return None


# ---------------------------------------------------------------------------
# Deterministic Fee Split & High-Water-Mark Sweep Planner
# ---------------------------------------------------------------------------


def compute_settlement_fee_split(
    realized_fee_nanoerg: int,
    *,
    current_hot_float_nanoerg: int = 0,
    operating_float_floor_nanoerg: int = OPERATING_FLOAT_FLOOR_NANOERG,
    owner_split_bps: int = OWNER_FEE_SPLIT_BPS,
) -> dict[str, Any]:
    """Compute exact integer split of realized protocol fees between Owner Treasury and Operating Float.

    Rules (zero floating point):
      - If hot operating float is already at or above `operating_float_floor_nanoerg`, `100%` of
        realized net fee accrues to `OWNER_TREASURY_ADDRESS`.
      - If hot operating float is below floor, `owner_split_bps / 10000` (default `70%`) accrues to
        `OWNER_TREASURY_ADDRESS`, and up to `30%` replenishes the float (any amount that would push
        float above the floor overflows directly to `OWNER_TREASURY_ADDRESS`).
      - Direct on-chain output emission requires `owner_treasury_nanoerg >= 1_000_000` (Ergo min box);
        smaller amounts accumulate in the hot wallet until the high-water-mark sweep threshold fires.
    """
    validate_owner_treasury_address()
    fee = _require_treasury_int(
        realized_fee_nanoerg, min_val=0, name="realized_fee_nanoerg", error_code="E_BAD_SPLIT_ARGS"
    )
    hot = _require_treasury_int(
        current_hot_float_nanoerg, min_val=0, name="current_hot_float_nanoerg", error_code="E_BAD_SPLIT_ARGS"
    )
    floor = _require_treasury_int(
        operating_float_floor_nanoerg,
        min_val=MIN_CHANGE_BOX_NANOERG,
        name="operating_float_floor_nanoerg",
        error_code="E_BAD_SPLIT_ARGS",
    )
    bps = _require_treasury_int(
        owner_split_bps, min_val=1, max_val=10_000, name="owner_split_bps", error_code="E_BAD_SPLIT_BPS"
    )

    float_deficit = max(0, floor - hot)
    if float_deficit == 0:
        owner_share = fee
        float_share = 0
        rule = "float_funded_100pct_to_owner"
    else:
        raw_float = (fee * (10_000 - bps)) // 10_000
        float_share = min(raw_float, float_deficit)
        owner_share = fee - float_share
        rule = f"replenish_float_{10_000 - bps}bps_owner_{bps}bps"

    direct_onchain_routable = owner_share >= MIN_CHANGE_BOX_NANOERG
    return {
        "realized_fee_nanoerg": fee,
        "owner_treasury_address": OWNER_TREASURY_ADDRESS,
        "owner_treasury_ergo_tree_hex": OWNER_TREASURY_ERGO_TREE_HEX,
        "owner_treasury_nanoerg": owner_share,
        "operating_float_retain_nanoerg": float_share,
        "projected_hot_float_nanoerg": hot + float_share,
        "operating_float_floor_nanoerg": floor,
        "owner_split_bps": bps,
        "routing_rule": rule,
        "direct_onchain_output_ready": direct_onchain_routable,
        "owner_treasury_output_box": (
            {
                "value": str(owner_share),
                "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX,
                "assets": [],
                "additionalRegisters": {},
            }
            if direct_onchain_routable
            else None
        ),
    }


@dataclass(frozen=True)
class SweepPlan:
    should_sweep: bool
    auto_sweep_armed: bool
    reason: str
    from_address: str
    to_address: str
    liquid_erg_nanoerg: int
    protected_erg_nanoerg: int
    operating_float_floor_nanoerg: int
    min_sweep_surplus_nanoerg: int
    high_water_trigger_nanoerg: int
    sweep_erg_nanoerg: int
    retained_float_nanoerg: int
    fee_nanoerg: int
    spendable_boxes: list[dict[str, Any]]
    protected_boxes: list[dict[str, Any]]
    sweep_tokens: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "should_sweep": self.should_sweep,
            "auto_sweep_armed": self.auto_sweep_armed,
            "reason": self.reason,
            "from_address": self.from_address,
            "to_address": self.to_address,
            "liquid_erg_nanoerg": self.liquid_erg_nanoerg,
            "protected_erg_nanoerg": self.protected_erg_nanoerg,
            "operating_float_floor_nanoerg": self.operating_float_floor_nanoerg,
            "min_sweep_surplus_nanoerg": self.min_sweep_surplus_nanoerg,
            "high_water_trigger_nanoerg": self.high_water_trigger_nanoerg,
            "headroom_to_trigger_nanoerg": max(0, self.high_water_trigger_nanoerg - self.liquid_erg_nanoerg),
            "sweep_erg_nanoerg": self.sweep_erg_nanoerg,
            "retained_float_nanoerg": self.retained_float_nanoerg,
            "fee_nanoerg": self.fee_nanoerg,
            "spendable_box_count": len(self.spendable_boxes),
            "protected_box_count": len(self.protected_boxes),
            "sweep_tokens": [{"tokenId": tid, "amount": amt} for tid, amt in sorted(self.sweep_tokens.items())],
        }


def _box_has_protected_token(box: dict[str, Any], protected_tokens: frozenset[str]) -> bool:
    for asset in box.get("assets") or []:
        tid = str(asset.get("tokenId") or "").strip().lower()
        if tid in protected_tokens:
            return True
    return False


def plan_treasury_sweep(
    utxos: list[dict[str, Any]],
    *,
    from_address: str = OPERATING_HOT_WALLET_ADDRESS,
    operating_float_floor_nanoerg: int = OPERATING_FLOAT_FLOOR_NANOERG,
    min_sweep_surplus_nanoerg: int = MIN_SWEEP_SURPLUS_NANOERG,
    fee_nanoerg: int = SWEEP_TX_FEE_NANOERG,
    sweep_reward_tokens: bool = True,
    protected_token_ids: frozenset[str] = PROTECTED_TOKEN_IDS,
    dust_test_verified: bool | None = None,
    log_path: str | pathlib.Path | None = None,
) -> SweepPlan:
    """Deterministically evaluate hot-wallet UTXOs against the Operating Float & High-Water-Mark Sweep Rule.

    Guarantees:
      - Protected sovereign boxes (Tracker Singleton NFT, V12/V15 Vault NFTs) are NEVER selected.
      - Hot operating wallet NEVER drops below `operating_float_floor_nanoerg`.
      - Single sweep capped at `HARD_MAX_SINGLE_SWEEP_NANOERG` (excess remains safely in change for next cycle).
      - Non-protected accrued reward tokens are swept to `OWNER_TREASURY_ADDRESS` whenever hot float is healthy.
    """
    validate_owner_treasury_address()
    decode_mainnet_p2pk_address(from_address)
    _require_treasury_int(
        operating_float_floor_nanoerg,
        min_val=MIN_CHANGE_BOX_NANOERG,
        name="operating_float_floor_nanoerg",
        error_code="E_BAD_FLOAT",
    )
    _require_treasury_int(
        min_sweep_surplus_nanoerg,
        min_val=MIN_CHANGE_BOX_NANOERG,
        name="min_sweep_surplus_nanoerg",
        error_code="E_BAD_MIN_SWEEP",
    )
    _require_treasury_int(
        fee_nanoerg,
        min_val=DEFAULT_TX_FEE_NANOERG,
        name="fee_nanoerg",
        error_code="E_BAD_FEE",
    )
    if not isinstance(sweep_reward_tokens, bool):
        raise TreasurySecurityError("sweep_reward_tokens must be a boolean", error_code="E_BAD_ARGS")
    if dust_test_verified is not None and not isinstance(dust_test_verified, bool):
        raise TreasurySecurityError("dust_test_verified must be a boolean or None", error_code="E_BAD_ARGS")
    if not isinstance(utxos, list):
        raise TreasurySecurityError("utxos must be a list of Ergo box dicts", error_code="E_BAD_UTXOS")

    armed = (get_verified_dust_test(load_payout_log(log_path)) is not None) if dust_test_verified is None else dust_test_verified

    protected_boxes: list[dict[str, Any]] = []
    spendable_boxes: list[dict[str, Any]] = []
    protected_erg = 0
    liquid_erg = 0
    reward_tokens: dict[str, int] = {}
    seen_box_ids: set[str] = set()

    for b in utxos:
        if not isinstance(b, dict):
            raise TreasurySecurityError("each UTXO entry must be a dict", error_code="E_BAD_UTXOS")
        raw_bid = b.get("boxId")
        if raw_bid is not None and str(raw_bid).strip() != "":
            norm_bid = _normalize_hex32_token(raw_bid, name="boxId", error_code="E_BAD_BOX_ID")
            if norm_bid in seen_box_ids:
                raise TreasurySecurityError(f"duplicate UTXO boxId {norm_bid[:16]}... in sweep inputs", error_code="E_DUPLICATE_UTXO")
            seen_box_ids.add(norm_bid)
        val = _parse_utxo_quantity(b.get("value"), name="box.value", error_code="E_BAD_BOX_VALUE")
        raw_assets = b.get("assets")
        if raw_assets is not None and not isinstance(raw_assets, list):
            raise TreasurySecurityError("box.assets must be a list", error_code="E_BAD_ASSETS")
        assets = raw_assets or []
        parsed_box_tokens: list[tuple[str, int]] = []
        for asset in assets:
            if not isinstance(asset, dict):
                raise TreasurySecurityError("box asset entry must be a dict", error_code="E_BAD_ASSETS")
            tid = _normalize_hex32_token(asset.get("tokenId"), name="tokenId", error_code="E_BAD_TOKEN_ID")
            amt = _parse_utxo_quantity(asset.get("amount"), name="token.amount", error_code="E_BAD_TOKEN_AMOUNT")
            parsed_box_tokens.append((tid, amt))

        if _box_has_protected_token(b, protected_token_ids):
            protected_boxes.append(b)
            protected_erg += val
            if protected_erg > _MAX_I64:
                raise TreasurySecurityError("protected_erg exceeds 64-bit signed Long", error_code="E_OVERFLOW")
            continue
        if parsed_box_tokens and not sweep_reward_tokens:
            protected_boxes.append(b)
            protected_erg += val
            if protected_erg > _MAX_I64:
                raise TreasurySecurityError("protected_erg exceeds 64-bit signed Long", error_code="E_OVERFLOW")
            continue
        spendable_boxes.append(b)
        liquid_erg += val
        if liquid_erg > _MAX_I64:
            raise TreasurySecurityError("liquid_erg exceeds 64-bit signed Long", error_code="E_OVERFLOW")
        for tid, amt in parsed_box_tokens:
            new_tok_amt = reward_tokens.get(tid, 0) + amt
            if new_tok_amt > _MAX_I64:
                raise TreasurySecurityError(f"token {tid[:16]}... sum exceeds 64-bit signed Long", error_code="E_OVERFLOW")
            reward_tokens[tid] = new_tok_amt

    trigger = operating_float_floor_nanoerg + min_sweep_surplus_nanoerg + fee_nanoerg
    max_sweepable_erg = liquid_erg - operating_float_floor_nanoerg - fee_nanoerg

    if not spendable_boxes:
        return SweepPlan(
            should_sweep=False,
            auto_sweep_armed=armed,
            reason="no_spendable_hot_utxos",
            from_address=from_address,
            to_address=OWNER_TREASURY_ADDRESS,
            liquid_erg_nanoerg=liquid_erg,
            protected_erg_nanoerg=protected_erg,
            operating_float_floor_nanoerg=operating_float_floor_nanoerg,
            min_sweep_surplus_nanoerg=min_sweep_surplus_nanoerg,
            high_water_trigger_nanoerg=trigger,
            sweep_erg_nanoerg=0,
            retained_float_nanoerg=liquid_erg,
            fee_nanoerg=fee_nanoerg,
            spendable_boxes=[],
            protected_boxes=protected_boxes,
            sweep_tokens={},
        )

    # Case 1: ERG surplus hits or exceeds high-water trigger -> sweep surplus (+ any reward tokens)
    if max_sweepable_erg >= min_sweep_surplus_nanoerg:
        sweep_erg = min(max_sweepable_erg, HARD_MAX_SINGLE_SWEEP_NANOERG)
        retained = liquid_erg - sweep_erg - fee_nanoerg
        return SweepPlan(
            should_sweep=True,
            auto_sweep_armed=armed,
            reason="surplus_above_high_water_mark" if armed else "surplus_ready_pending_dust_test_gate",
            from_address=from_address,
            to_address=OWNER_TREASURY_ADDRESS,
            liquid_erg_nanoerg=liquid_erg,
            protected_erg_nanoerg=protected_erg,
            operating_float_floor_nanoerg=operating_float_floor_nanoerg,
            min_sweep_surplus_nanoerg=min_sweep_surplus_nanoerg,
            high_water_trigger_nanoerg=trigger,
            sweep_erg_nanoerg=sweep_erg,
            retained_float_nanoerg=retained,
            fee_nanoerg=fee_nanoerg,
            spendable_boxes=spendable_boxes,
            protected_boxes=protected_boxes,
            sweep_tokens=reward_tokens,
        )

    # Case 2 (T4-07): ONLY allowlisted valuable collateral tokens (rsBTC/USE/SigUSD) may trigger
    # a standalone reward-token sweep — arbitrary dust spam tokens NEVER bleed the operating float!
    allowlisted_reward_tokens = {
        tid: amt for tid, amt in reward_tokens.items() if tid.lower() in SWEEPABLE_REWARD_TOKEN_IDS
    }
    if sweep_reward_tokens and allowlisted_reward_tokens and max_sweepable_erg >= MIN_CHANGE_BOX_NANOERG:
        sweep_erg = MIN_CHANGE_BOX_NANOERG
        retained = liquid_erg - sweep_erg - fee_nanoerg
        return SweepPlan(
            should_sweep=True,
            auto_sweep_armed=armed,
            reason="accrued_reward_tokens_sweep" if armed else "reward_tokens_ready_pending_dust_test_gate",
            from_address=from_address,
            to_address=OWNER_TREASURY_ADDRESS,
            liquid_erg_nanoerg=liquid_erg,
            protected_erg_nanoerg=protected_erg,
            operating_float_floor_nanoerg=operating_float_floor_nanoerg,
            min_sweep_surplus_nanoerg=min_sweep_surplus_nanoerg,
            high_water_trigger_nanoerg=trigger,
            sweep_erg_nanoerg=sweep_erg,
            retained_float_nanoerg=retained,
            fee_nanoerg=fee_nanoerg,
            spendable_boxes=spendable_boxes,
            protected_boxes=protected_boxes,
            sweep_tokens=reward_tokens,
        )

    return SweepPlan(
        should_sweep=False,
        auto_sweep_armed=armed,
        reason="below_high_water_trigger_retaining_operating_float",
        from_address=from_address,
        to_address=OWNER_TREASURY_ADDRESS,
        liquid_erg_nanoerg=liquid_erg,
        protected_erg_nanoerg=protected_erg,
        operating_float_floor_nanoerg=operating_float_floor_nanoerg,
        min_sweep_surplus_nanoerg=min_sweep_surplus_nanoerg,
        high_water_trigger_nanoerg=trigger,
        sweep_erg_nanoerg=0,
        retained_float_nanoerg=liquid_erg,
        fee_nanoerg=fee_nanoerg,
        spendable_boxes=spendable_boxes,
        protected_boxes=protected_boxes,
        sweep_tokens={},
    )


def build_mainnet_treasury_sweep_tx(
    *,
    client: ErgoMainnetClient | None = None,
    from_address: str = OPERATING_HOT_WALLET_ADDRESS,
    destination_address: str = OWNER_TREASURY_ADDRESS,
    dust_test_mode: bool = False,
    dust_amount_nanoerg: int = 2_000_000,
    operating_float_floor_nanoerg: int = OPERATING_FLOAT_FLOOR_NANOERG,
    min_sweep_surplus_nanoerg: int = MIN_SWEEP_SURPLUS_NANOERG,
    fee_nanoerg: int = SWEEP_TX_FEE_NANOERG,
    provided_utxos: list[dict[str, Any]] | None = None,
    creation_height: int | None = None,
    dust_test_verified: bool | None = None,
    log_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Build exact unsigned EIP-12 & Ergo-Node Mainnet TX routing either a bounded live dust test
    or a high-water-mark surplus sweep strictly to immutable `OWNER_TREASURY_ADDRESS`.
    """
    validate_owner_treasury_address(destination_address)
    from_pk33 = decode_mainnet_p2pk_address(from_address)
    from_tree = p2pk_ergo_tree_hex(from_pk33)
    if not isinstance(dust_test_mode, bool):
        raise TreasurySecurityError("dust_test_mode must be a boolean", error_code="E_BAD_ARGS")
    _require_treasury_int(fee_nanoerg, min_val=DEFAULT_TX_FEE_NANOERG, name="fee_nanoerg", error_code="E_BAD_FEE")
    if creation_height is not None:
        _require_treasury_int(creation_height, min_val=0, max_val=(1 << 31) - 1, name="creation_height", error_code="E_BAD_HEIGHT")

    mn = client or ErgoMainnetClient()
    height = mn._resolve_live_height(creation_height)
    utxos = list(provided_utxos) if provided_utxos is not None else mn.fetch_unspent_boxes(from_address, limit=50)

    if dust_test_mode:
        payout = _require_treasury_int(
            dust_amount_nanoerg,
            min_val=MIN_CHANGE_BOX_NANOERG,
            max_val=HARD_MAX_DUST_TEST_NANOERG,
            name="dust_amount_nanoerg",
            error_code="E_BAD_DUST_AMOUNT",
        )
        # Validate UTXO integrity & duplicate boxId protection identically before dust selection
        plan_treasury_sweep(
            utxos,
            from_address=from_address,
            operating_float_floor_nanoerg=operating_float_floor_nanoerg,
            min_sweep_surplus_nanoerg=min_sweep_surplus_nanoerg,
            fee_nanoerg=fee_nanoerg,
            dust_test_verified=True,
        )
        # Select ONLY pure-ERG spendable boxes (never touch protected NFTs or reward token boxes during dust test!)
        pure_boxes = [
            b for b in utxos
            if not (b.get("assets") or []) and not _box_has_protected_token(b, PROTECTED_TOKEN_IDS)
        ]
        pure_boxes.sort(key=lambda b: _parse_utxo_quantity(b["value"], name="box.value", error_code="E_BAD_BOX_VALUE"), reverse=True)
        selected: list[dict[str, Any]] = []
        total_in = 0
        needed = payout + fee_nanoerg + MIN_POST_DUST_FLOAT_NANOERG
        for b in pure_boxes:
            selected.append(b)
            total_in += _parse_utxo_quantity(b["value"], name="box.value", error_code="E_BAD_BOX_VALUE")
            if total_in >= needed:
                break
        if total_in < needed:
            raise TreasurySecurityError(
                f"insufficient pure-ERG hot float for safe dust test: have {total_in}, need >= {needed} "
                f"(retaining >= {MIN_POST_DUST_FLOAT_NANOERG} nanoERG operating float)",
                error_code="E_INSUFFICIENT_FLOAT_FOR_DUST",
            )
        retained = total_in - payout - fee_nanoerg
        sweep_tokens: dict[str, int] = {}
        kind = "dust_test"
        plan_dict = {
            "mode": "dust_test",
            "sweep_erg_nanoerg": payout,
            "retained_float_nanoerg": retained,
            "fee_nanoerg": fee_nanoerg,
            "protected_boxes_untouched": True,
        }
    else:
        plan = plan_treasury_sweep(
            utxos,
            from_address=from_address,
            operating_float_floor_nanoerg=operating_float_floor_nanoerg,
            min_sweep_surplus_nanoerg=min_sweep_surplus_nanoerg,
            fee_nanoerg=fee_nanoerg,
            dust_test_verified=dust_test_verified,
            log_path=log_path,
        )
        if not plan.auto_sweep_armed:
            raise TreasurySecurityError(
                "automated treasury sweep is disarmed until a confirmed live Mainnet dust-test TX is logged",
                error_code="E_DUST_TEST_REQUIRED",
            )
        if not plan.should_sweep:
            raise TreasurySecurityError(
                f"no surplus to sweep ({plan.reason}): liquid={plan.liquid_erg_nanoerg} < trigger={plan.high_water_trigger_nanoerg}",
                error_code="E_NO_SURPLUS_TO_SWEEP",
            )
        selected = list(plan.spendable_boxes)
        total_in = sum(int(b["value"]) for b in selected)
        payout = plan.sweep_erg_nanoerg
        retained = plan.retained_float_nanoerg
        sweep_tokens = dict(plan.sweep_tokens)
        kind = "high_water_sweep"
        plan_dict = plan.to_dict()

    # Double-check conservation & immutable destination before building outputs
    if retained < MIN_CHANGE_BOX_NANOERG:
        raise TreasurySecurityError("retained operating float below Ergo dust floor", error_code="E_FLOAT_UNDERFLOW")
    if payout + retained + fee_nanoerg != total_in:
        raise TreasurySecurityError("ERG conservation violation in treasury sweep builder", error_code="E_CONSERVATION")

    # Verify input token sum == output token sum (zero token burn!)
    input_tokens: dict[str, int] = {}
    for b in selected:
        for asset in b.get("assets") or []:
            tid = _normalize_hex32_token(asset["tokenId"], name="tokenId", error_code="E_BAD_TOKEN_ID")
            if tid in PROTECTED_TOKEN_IDS:
                raise TreasurySecurityError(f"protected token {tid} leaked into sweep inputs", error_code="E_PROTECTED_TOKEN")
            amt = _parse_utxo_quantity(asset["amount"], name="token.amount", error_code="E_BAD_TOKEN_AMOUNT")
            input_tokens[tid] = input_tokens.get(tid, 0) + amt
    if input_tokens != sweep_tokens:
        raise TreasurySecurityError("token conservation mismatch in treasury sweep", error_code="E_TOKEN_CONSERVATION")

    outputs: list[dict[str, Any]] = [
        {
            "value": str(payout),
            "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX,
            "assets": [{"tokenId": tid, "amount": str(amt)} for tid, amt in sorted(sweep_tokens.items())],
            "creationHeight": height,
            "additionalRegisters": {},
        },
        {
            "value": str(retained),
            "ergoTree": from_tree,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        },
        {
            "value": str(fee_nanoerg),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        },
    ]

    eip12_inputs = [
        {
            "boxId": str(b["boxId"]),
            "transactionId": str(b.get("transactionId", "")),
            "index": int(b.get("index", 0)),
            "ergoTree": str(b["ergoTree"]),
            "creationHeight": int(b["creationHeight"]),
            "value": str(b["value"]),
            "assets": [{"tokenId": str(t["tokenId"]), "amount": str(t["amount"])} for t in (b.get("assets") or [])],
            "additionalRegisters": _normalize_eip12_registers(b.get("additionalRegisters")),
            "extension": {},
        }
        for b in selected
    ]
    eip12_tx = {"inputs": eip12_inputs, "dataInputs": [], "outputs": outputs}
    node_tx = {
        "inputs": [{"boxId": str(b["boxId"]), "extension": {}} for b in selected],
        "dataInputs": [],
        "outputs": [
            {
                **o,
                "value": int(o["value"]),
                "assets": [{"tokenId": t["tokenId"], "amount": int(t["amount"])} for t in o["assets"]],
            }
            for o in outputs
        ],
    }

    return {
        "ok": True,
        "schema": "valun-mainnet-treasury-sweep-tx/1",
        "network": "ergo-mainnet",
        "kind": kind,
        "creation_height": height,
        "owner_treasury_address": OWNER_TREASURY_ADDRESS,
        "owner_treasury_ergo_tree_hex": OWNER_TREASURY_ERGO_TREE_HEX,
        "from_address": from_address,
        "summary": {
            "kind": kind,
            "payout_nanoerg": payout,
            "retained_float_nanoerg": retained,
            "miner_fee_nanoerg": fee_nanoerg,
            "tokens_swept": [{"tokenId": tid, "amount": amt} for tid, amt in sorted(sweep_tokens.items())],
            "input_box_count": len(selected),
            "total_input_nanoerg": total_in,
        },
        "plan": plan_dict,
        "eip12_unsigned_tx": eip12_tx,
        "ergo_node_unsigned_tx": node_tx,
    }


def get_live_treasury_status(
    *,
    client: ErgoMainnetClient | None = None,
    hot_wallet_address: str = OPERATING_HOT_WALLET_ADDRESS,
    provided_utxos: list[dict[str, Any]] | None = None,
    log_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Assemble live Ergo Mainnet two-tier treasury status, float headroom, dust-test proof & audit log."""
    validation = validate_owner_treasury_address()
    entries = load_payout_log(log_path)
    dust = get_verified_dust_test(entries)

    live_fetch_ok = False
    live_error: str | None = None
    utxos: list[dict[str, Any]] = []
    if provided_utxos is not None:
        utxos = list(provided_utxos)
        live_fetch_ok = True
    else:
        try:
            mn = client or ErgoMainnetClient()
            utxos = mn.fetch_unspent_boxes(hot_wallet_address, limit=50)
            live_fetch_ok = True
        except Exception as exc:
            live_error = str(exc)

    plan = plan_treasury_sweep(
        utxos,
        from_address=hot_wallet_address,
        dust_test_verified=(dust is not None),
        log_path=log_path,
    )

    total_paid_nanoerg = sum(int(e.get("amount_nanoerg", 0)) for e in entries if e.get("verified_onchain"))
    return {
        "ok": True,
        "schema": "valun-treasury-status/1",
        "owner_treasury": validation,
        "operating_hot_wallet": {
            "address": hot_wallet_address,
            "explorer_url": f"{ERGO_EXPLORER_WEB}/addresses/{hot_wallet_address}",
            "live_utxo_fetch_ok": live_fetch_ok,
            "live_utxo_error": live_error,
            "liquid_pure_erg_nanoerg": plan.liquid_erg_nanoerg,
            "protected_assets_erg_nanoerg": plan.protected_erg_nanoerg,
            "protected_box_count": len(plan.protected_boxes),
        },
        "policy": {
            "architecture": "two_tier_operating_float_plus_immutable_owner_treasury",
            "operating_float_floor_nanoerg": OPERATING_FLOAT_FLOOR_NANOERG,
            "min_sweep_surplus_nanoerg": MIN_SWEEP_SURPLUS_NANOERG,
            "sweep_tx_fee_nanoerg": SWEEP_TX_FEE_NANOERG,
            "high_water_trigger_nanoerg": HIGH_WATER_TRIGGER_NANOERG,
            "hard_max_single_sweep_nanoerg": HARD_MAX_SINGLE_SWEEP_NANOERG,
            "settlement_fee_split_owner_bps": OWNER_FEE_SPLIT_BPS,
            "settlement_fee_split_float_bps": FLOAT_REPLENISH_BPS,
            "post_floor_surplus_to_owner_bps": 10_000,
            "protected_token_ids": sorted(PROTECTED_TOKEN_IDS),
        },
        "dust_test_gate": {
            "verified": dust is not None,
            "auto_sweep_armed": dust is not None,
            "confirmed_dust_tx": dust,
        },
        "current_sweep_plan": plan.to_dict(),
        "audit_log": {
            "total_verified_payouts": sum(1 for e in entries if e.get("verified_onchain")),
            "total_verified_swept_nanoerg": total_paid_nanoerg,
            "entries": entries[-25:],
        },
    }
