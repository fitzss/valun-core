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
    tx_id = str(entry.get("tx_id") or "").strip()
    if len(tx_id) != 64:
        raise TreasurySecurityError("tx_id must be a 64-hex Ergo Mainnet transaction ID", error_code="E_BAD_TX_ID")
    amount = int(entry.get("amount_nanoerg", 0))
    if amount < MIN_CHANGE_BOX_NANOERG:
        raise TreasurySecurityError("amount_nanoerg must be >= 1_000_000", error_code="E_BAD_AMOUNT")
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
        "inclusion_height": int(entry.get("inclusion_height", 0)),
        "block_id": str(entry.get("block_id") or ""),
        "from_address": str(entry.get("from_address") or OPERATING_HOT_WALLET_ADDRESS),
        "to_address": OWNER_TREASURY_ADDRESS,
        "amount_nanoerg": amount,
        "tokens_swept": list(entry.get("tokens_swept") or []),
        "fee_nanoerg": int(entry.get("fee_nanoerg", SWEEP_TX_FEE_NANOERG)),
        "remaining_float_nanoerg": int(entry.get("remaining_float_nanoerg", 0)),
        "verified_onchain": bool(entry.get("verified_onchain", False)),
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
    fee = int(realized_fee_nanoerg)
    hot = int(current_hot_float_nanoerg)
    floor = int(operating_float_floor_nanoerg)
    bps = int(owner_split_bps)
    if fee < 0 or hot < 0 or floor < MIN_CHANGE_BOX_NANOERG:
        raise TreasurySecurityError("invalid non-negative integer fee/float operands", error_code="E_BAD_SPLIT_ARGS")
    if not (1 <= bps <= 10_000):
        raise TreasurySecurityError("owner_split_bps must be within 1..10000", error_code="E_BAD_SPLIT_BPS")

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
    if operating_float_floor_nanoerg < MIN_CHANGE_BOX_NANOERG:
        raise TreasurySecurityError("operating_float_floor_nanoerg must be >= 1_000_000", error_code="E_BAD_FLOAT")
    if min_sweep_surplus_nanoerg < MIN_CHANGE_BOX_NANOERG:
        raise TreasurySecurityError("min_sweep_surplus_nanoerg must be >= 1_000_000", error_code="E_BAD_MIN_SWEEP")
    if fee_nanoerg < DEFAULT_TX_FEE_NANOERG:
        raise TreasurySecurityError("fee_nanoerg must be >= 1_000_000", error_code="E_BAD_FEE")

    armed = (get_verified_dust_test(load_payout_log(log_path)) is not None) if dust_test_verified is None else bool(dust_test_verified)

    protected_boxes: list[dict[str, Any]] = []
    spendable_boxes: list[dict[str, Any]] = []
    protected_erg = 0
    liquid_erg = 0
    reward_tokens: dict[str, int] = {}

    for b in utxos:
        val = int(b.get("value", 0))
        if _box_has_protected_token(b, protected_token_ids):
            protected_boxes.append(b)
            protected_erg += val
            continue
        assets = b.get("assets") or []
        if assets and not sweep_reward_tokens:
            protected_boxes.append(b)
            protected_erg += val
            continue
        spendable_boxes.append(b)
        liquid_erg += val
        for asset in assets:
            tid = str(asset["tokenId"]).strip()
            amt = int(asset["amount"])
            if amt > 0:
                reward_tokens[tid] = reward_tokens.get(tid, 0) + amt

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

    mn = client or ErgoMainnetClient()
    height = mn._resolve_live_height(creation_height)
    utxos = list(provided_utxos) if provided_utxos is not None else mn.fetch_unspent_boxes(from_address, limit=50)

    if dust_test_mode:
        payout = int(dust_amount_nanoerg)
        if not (MIN_CHANGE_BOX_NANOERG <= payout <= HARD_MAX_DUST_TEST_NANOERG):
            raise TreasurySecurityError(
                f"dust_amount_nanoerg must be between {MIN_CHANGE_BOX_NANOERG} and {HARD_MAX_DUST_TEST_NANOERG}",
                error_code="E_BAD_DUST_AMOUNT",
            )
        # Select ONLY pure-ERG spendable boxes (never touch protected NFTs or reward token boxes during dust test!)
        pure_boxes = [
            b for b in utxos
            if not (b.get("assets") or []) and not _box_has_protected_token(b, PROTECTED_TOKEN_IDS)
        ]
        pure_boxes.sort(key=lambda b: int(b["value"]), reverse=True)
        selected: list[dict[str, Any]] = []
        total_in = 0
        needed = payout + fee_nanoerg + MIN_POST_DUST_FLOAT_NANOERG
        for b in pure_boxes:
            selected.append(b)
            total_in += int(b["value"])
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
            tid = str(asset["tokenId"]).strip()
            if tid.lower() in PROTECTED_TOKEN_IDS:
                raise TreasurySecurityError(f"protected token {tid} leaked into sweep inputs", error_code="E_PROTECTED_TOKEN")
            input_tokens[tid] = input_tokens.get(tid, 0) + int(asset["amount"])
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
