"""Live Ergo Mainnet Dual-Node Client, UTXO Indexer, Sigma Register Decoder, Invariant Watchdog,
and EIP-12 / Ergo 6.0.8 V12 Genesis Transaction Builder & Broadcaster (Zero Runtime Deps).

Talks directly to real Ergo Mainnet infrastructure:
  - Primary Explorer-enabled full node: http://213.239.193.208:9053
  - Secondary independent verifier node: http://159.65.11.55:9053
  - Official Ergo Mainnet Explorer API: https://api.ergoplatform.com/api/v1

Hard Safety Guarantees:
  - NEVER handles, stores, logs, or requests any private key or mnemonic.
  - Strict Mainnet P2PK base58 checksum validation (prefix 0x01 + 33B secp256k1 + 4B blake2b256).
  - Preserves ALL non-ERG tokens on selected owner inputs in change output (zero accidental token burn).
  - Hard single-genesis cap (`HARD_MAX_GENESIS_NANOERG = 25 ERG`) and min floor checks before emitting unsigned TXs.
  - Pre-validates any externally signed TX against Mainnet `/transactions/check` before dual-node broadcast.
"""

from __future__ import annotations

import importlib.resources
import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from .cbor import blake2b256
from .ergo_tx import (
    DEFAULT_TX_FEE_NANOERG,
    ERGO_MINER_FEE_TREE_HEX,
    p2pk_ergo_tree_hex,
    sigma_coll_byte,
    sigma_coll_long,
)
from .schnorr import validate_pubkey

DEFAULT_MAINNET_PRIMARY_URL = "http://213.239.193.208:9053"
DEFAULT_MAINNET_SECONDARY_URL = "http://159.65.11.55:9053"
DEFAULT_MAINNET_EXPLORER_API = "https://api.ergoplatform.com/api/v1"
ERGO_EXPLORER_WEB = "https://explorer.ergoplatform.com/en"

MIN_CHANGE_BOX_NANOERG = 1_000_000  # 0.001 ERG Ergo dust floor
MIN_GENESIS_NANOERG = 200_000_000  # 0.20 ERG minimum genesis vault funding
HARD_MAX_GENESIS_NANOERG = 25_000_000_000  # 25.0 ERG hard safety cap per genesis tx
MAX_CONSENSUS_HEIGHT_SKEW = 3

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}


class ErgoMainnetError(ValueError):
    """Raised on Ergo Mainnet address, UTXO, tx construction, or broadcast validation failures."""

    def __init__(self, message: str, error_code: str = "E_MAINNET") -> None:
        super().__init__(message)
        self.error_code = error_code


# ---------------------------------------------------------------------------
# Pure-Python Base58 Mainnet P2PK Decoder & Sigma Constant Decoders
# ---------------------------------------------------------------------------


def b58decode(s: str) -> bytes:
    if not isinstance(s, str) or not s:
        raise ErgoMainnetError("empty base58 string", error_code="E_BAD_ADDRESS")
    num = 0
    for ch in s:
        val = _B58_MAP.get(ch)
        if val is None:
            raise ErgoMainnetError(f"invalid base58 character {ch!r}", error_code="E_BAD_ADDRESS")
        num = num * 58 + val
    leading_zeros = 0
    for ch in s:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_zeros) + raw


def decode_mainnet_p2pk_address(address: str) -> bytes:
    """Validate an Ergo Mainnet P2PK address (`9...`) and return its 33-byte compressed pubkey."""
    raw = b58decode(address.strip())
    if len(raw) != 38:
        raise ErgoMainnetError(
            f"expected 38-byte Mainnet P2PK address, got {len(raw)} bytes",
            error_code="E_BAD_ADDRESS",
        )
    prefix = raw[0]
    if prefix != 0x01:
        raise ErgoMainnetError(
            f"address prefix 0x{prefix:02x} is not Ergo Mainnet P2PK (0x01); testnet addresses rejected",
            error_code="E_NOT_MAINNET_P2PK",
        )
    body, checksum = raw[:34], raw[34:]
    expected = blake2b256(body)[:4]
    if checksum != expected:
        raise ErgoMainnetError("Ergo Mainnet address blake2b256 checksum mismatch", error_code="E_BAD_CHECKSUM")
    pubkey33 = raw[1:34]
    try:
        validate_pubkey(pubkey33)
    except Exception as exc:
        raise ErgoMainnetError(f"invalid secp256k1 pubkey in address: {exc}", error_code="E_BAD_PUBKEY") from exc
    return pubkey33


def _vlq_decode(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("VLQ overflow")
    raise ValueError("truncated VLQ")


def _zigzag_decode(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def decode_sigma_coll_byte(hex_str: str) -> bytes:
    buf = bytes.fromhex(hex_str)
    if not buf or buf[0] != 0x0E:
        raise ValueError("not Coll[Byte] (0x0e)")
    length, pos = _vlq_decode(buf, 1)
    out = buf[pos : pos + length]
    if len(out) != length:
        raise ValueError("truncated Coll[Byte]")
    return out


def decode_sigma_coll_long(hex_str: str) -> list[int]:
    buf = bytes.fromhex(hex_str)
    if not buf or buf[0] != 0x11:
        raise ValueError("not Coll[Long] (0x11)")
    count, pos = _vlq_decode(buf, 1)
    out: list[int] = []
    for _ in range(count):
        zz, pos = _vlq_decode(buf, pos)
        out.append(_zigzag_decode(zz))
    return out


def _normalize_eip12_registers(regs: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (regs or {}).items():
        if isinstance(v, str):
            out[str(k)] = v
        elif isinstance(v, dict) and isinstance(v.get("serializedValue"), str):
            out[str(k)] = str(v["serializedValue"])
    return out


def _reg_hex(regs: dict[str, Any], key: str) -> str | None:
    val = regs.get(key)
    if isinstance(val, str):
        return val
    if isinstance(val, dict) and isinstance(val.get("serializedValue"), str):
        return str(val["serializedValue"])
    return None


def decode_v12_vault_box(box: dict[str, Any], *, expected_r5_hex: str) -> dict[str, Any]:
    """Decode & invariant-check a real live Ergo Mainnet V12 Autonomous Bank Vault UTXO."""
    regs = box.get("additionalRegisters") or {}
    r4_h = _reg_hex(regs, "R4")
    r5_h = _reg_hex(regs, "R5")
    r6_h = _reg_hex(regs, "R6")
    r7_h = _reg_hex(regs, "R7")
    r8_h = _reg_hex(regs, "R8")

    alerts: list[str] = []
    decoded: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "creation_height": int(box.get("creationHeight", 0)),
        "assets": list(box.get("assets") or []),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_v12_layout": False,
        "invariants_ok": False,
        "alerts": alerts,
    }
    try:
        if not all([r4_h, r5_h, r6_h, r7_h, r8_h]):
            raise ValueError("missing required R4..R8 registers")
        keys66 = decode_sigma_coll_byte(r4_h)  # type: ignore[arg-type]
        hashes64 = decode_sigma_coll_byte(r5_h)  # type: ignore[arg-type]
        params5 = decode_sigma_coll_long(r6_h)  # type: ignore[arg-type]
        acct4 = decode_sigma_coll_long(r7_h)  # type: ignore[arg-type]
        digest32 = decode_sigma_coll_byte(r8_h)  # type: ignore[arg-type]
        if len(keys66) != 66 or len(hashes64) != 64 or len(params5) != 5 or len(acct4) != 4 or len(digest32) != 32:
            raise ValueError("unexpected V12 register field lengths")

        min_floor, max_single, max_agg, min_fee_bps, max_drawdown = params5
        active_comm, cum_fees, cum_losses, total_settled = acct4
        val = int(box.get("value", 0))
        tokens = list(box.get("assets") or [])
        nft_id = tokens[0]["tokenId"] if tokens else None

        if not tokens or int(tokens[0].get("amount", 0)) != 1:
            alerts.append("MISSING_SINGLETON_BANK_NFT")
        if hashes64.hex() != expected_r5_hex:
            alerts.append("R5_COVENANT_HASH_MISMATCH")
        if val < min_floor:
            alerts.append("BELOW_MIN_RESERVE_FLOOR")
        if active_comm > max_agg:
            alerts.append("EXCEEDS_MAX_AGGREGATE_EXPOSURE")
        breaker_state = "HALTED" if cum_losses >= max_drawdown else ("RESTRICTED" if cum_losses * 2 >= max_drawdown else "OPEN")
        if breaker_state == "HALTED":
            alerts.append("ONCHAIN_CIRCUIT_BREAKER_HALTED")

        decoded.update({
            "valid_v12_layout": True,
            "invariants_ok": len(alerts) == 0,
            "bank_vault_nft": nft_id,
            "owner_cold_pubkey": keys66[:33].hex(),
            "bank_hot_pubkey": keys66[33:].hex(),
            "r5_pinned_hashes_match": hashes64.hex() == expected_r5_hex,
            "risk_params_r6": {
                "min_reserve_floor_nanoerg": min_floor,
                "max_single_bill_cap_nanoerg": max_single,
                "max_aggregate_exposure_nanoerg": max_agg,
                "min_fee_bps": min_fee_bps,
                "max_drawdown_cap_nanoerg": max_drawdown,
            },
            "accounting_r7": {
                "active_committed_nanoerg": active_comm,
                "cumulative_fees_earned_nanoerg": cum_fees,
                "cumulative_losses_nanoerg": cum_losses,
                "total_deals_settled": total_settled,
            },
            "avl_digest_r8": digest32.hex(),
            "circuit_breaker_state": breaker_state,
        })
    except Exception as exc:
        alerts.append(f"DECODE_ERROR:{exc}")
    return decoded


# ---------------------------------------------------------------------------
# Live Ergo Mainnet Dual-Node Client, Watchdog & Genesis TX Builder
# ---------------------------------------------------------------------------


def _load_manifest() -> dict[str, Any]:
    pkg = importlib.resources.files("valun_core").joinpath("package_data").joinpath("COMPILED_MANIFEST.json")
    return json.loads(pkg.read_text(encoding="utf-8"))


class ErgoMainnetClient:
    """Live Ergo Mainnet dual-node observer, UTXO scanner, invariant watchdog, and TX builder/broadcaster."""

    def __init__(
        self,
        *,
        primary_url: str | None = DEFAULT_MAINNET_PRIMARY_URL,
        secondary_url: str | None = DEFAULT_MAINNET_SECONDARY_URL,
        explorer_api_url: str | None = DEFAULT_MAINNET_EXPLORER_API,
        cache_ttl_sec: float = 45.0,
        timeout_sec: float = 5.0,
    ) -> None:
        self.primary_url = primary_url.rstrip("/") if primary_url else None
        self.secondary_url = secondary_url.rstrip("/") if secondary_url else None
        self.explorer_api_url = explorer_api_url.rstrip("/") if explorer_api_url else None
        self._ttl = float(cache_ttl_sec)
        self._timeout = float(timeout_sec)
        self._manifest = _load_manifest()
        self._lock = threading.Lock()
        self._last_scan: float = -1e9
        self._cached_scan: dict[str, Any] | None = None

        c = self._manifest["contracts"]
        self.v12_vault_meta = c["v12_autonomous_bank_vault.es"]
        self.v12_claim_meta = c["v12_discount_claim.es"]
        self.v09_vault_meta = c["v09_acceptance_vault.es"]
        self.v03r_reserve_meta = c["v03r_anti_omission_reserve.es"]
        self.v03c_channel_meta = c["v03c_prepaid_channel.es"]
        self.expected_r5_hex = self.v09_vault_meta["ergo_tree_blake2b256"] + self.v12_claim_meta["ergo_tree_blake2b256"]

    def _http_req(
        self,
        url: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        content_type: str = "application/json",
    ) -> Any:
        headers = {"Accept": "application/json", "User-Agent": "valun-core-mainnet/0.4"}
        if body is not None:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8")
            return json.loads(raw)

    def fetch_node_info(self, base_url: str | None) -> dict[str, Any]:
        if not base_url:
            return {"configured": False, "reachable": False}
        try:
            d = self._http_req(f"{base_url}/info")
            return {
                "configured": True,
                "reachable": True,
                "url": base_url,
                "name": d.get("name"),
                "network": d.get("network"),
                "app_version": d.get("appVersion"),
                "full_height": d.get("fullHeight"),
                "headers_height": d.get("headersHeight"),
                "peers_count": d.get("peersCount"),
                "is_explorer": bool(d.get("isExplorer")),
                "best_block_id": d.get("bestFullHeaderId"),
                "checked_at": int(time.time()),
            }
        except Exception as exc:
            return {
                "configured": True,
                "reachable": False,
                "url": base_url,
                "error": type(exc).__name__,
                "checked_at": int(time.time()),
            }

    def fetch_explorer_state(self) -> dict[str, Any]:
        if not self.explorer_api_url:
            return {"configured": False, "reachable": False}
        try:
            d = self._http_req(f"{self.explorer_api_url}/networkState")
            return {
                "configured": True,
                "reachable": True,
                "url": self.explorer_api_url,
                "name": "ergo-platform-explorer-v1",
                "network": "mainnet",
                "full_height": d.get("height"),
                "best_block_id": d.get("lastBlockId"),
                "checked_at": int(time.time()),
            }
        except Exception as exc:
            return {
                "configured": True,
                "reachable": False,
                "url": self.explorer_api_url,
                "error": type(exc).__name__,
                "checked_at": int(time.time()),
            }

    def fetch_unspent_boxes(self, address: str, *, limit: int = 25) -> list[dict[str, Any]]:
        """Fetch real unspent Mainnet boxes via official Ergo Explorer API, falling back to Primary Explorer Node."""
        last_err: Exception | None = None
        if self.explorer_api_url:
            try:
                res = self._http_req(f"{self.explorer_api_url}/boxes/unspent/byAddress/{address}?limit={int(limit)}")
                if isinstance(res, dict) and isinstance(res.get("items"), list):
                    return list(res["items"])
            except Exception as exc:
                last_err = exc
        if self.primary_url:
            try:
                res = self._http_req(
                    f"{self.primary_url}/blockchain/box/unspent/byAddress?offset=0&limit={int(limit)}",
                    method="POST",
                    body=address.encode("utf-8"),
                    content_type="text/plain",
                )
                if isinstance(res, list):
                    return res
            except Exception as exc:
                last_err = exc
        if last_err is not None:
            raise ErgoMainnetError(f"failed to fetch Mainnet UTXOs for address: {last_err}", error_code="E_RPC_UNAVAILABLE")
        return []

    def scan_live_state(self, *, force: bool = False) -> dict[str, Any]:
        """Multi-source Ergo Mainnet consensus check + live UTXO scan across V12/V09/V03R contracts + invariant watchdog."""
        now = time.monotonic()
        with self._lock:
            if not force and self._cached_scan is not None and (now - self._last_scan) < self._ttl:
                return json.loads(json.dumps(self._cached_scan))
            self._last_scan = now

        if not self.primary_url and not self.secondary_url and not self.explorer_api_url:
            snap = {
                "ok": True,
                "network": "offline",
                "is_mainnet": False,
                "mainnet_rpc_live": False,
                "mainnet_vault_live": False,
                "consensus": {"dual_node_verified": False, "height_skew": None, "alerts": ["OFFLINE_MODE"]},
                "contracts": self._contract_directory(),
                "live_vaults": [],
                "checked_at": int(time.time()),
            }
            with self._lock:
                self._cached_scan = snap
            return json.loads(json.dumps(snap))

        primary = self.fetch_node_info(self.primary_url)
        secondary = self.fetch_node_info(self.secondary_url)
        explorer = self.fetch_explorer_state()
        alerts: list[str] = []

        valid_sources = [
            src
            for src in (primary, secondary, explorer)
            if src.get("reachable") and src.get("network") == "mainnet" and isinstance(src.get("full_height"), int)
        ]
        heights = [int(src["full_height"]) for src in valid_sources]
        height_skew: int | None = None
        dual_ok = False
        if len(heights) >= 2:
            height_skew = max(heights) - min(heights)
            dual_ok = height_skew <= MAX_CONSENSUS_HEIGHT_SKEW
            if height_skew > MAX_CONSENSUS_HEIGHT_SKEW:
                alerts.append(f"DUAL_NODE_HEIGHT_SKEW:{height_skew}")
        elif len(heights) == 0:
            alerts.append("ALL_MAINNET_RPCS_UNREACHABLE")
        else:
            alerts.append("SINGLE_MAINNET_SOURCE_ONLY")

        # Scan live unspent boxes at canonical Mainnet P2S contract addresses
        def _safe_boxes(addr: str) -> list[dict[str, Any]]:
            try:
                return self.fetch_unspent_boxes(addr, limit=10)
            except Exception:
                return []

        v12_raw = _safe_boxes(self.v12_vault_meta["p2s_address"])
        v09_raw = _safe_boxes(self.v09_vault_meta["p2s_address"])
        v03r_raw = _safe_boxes(self.v03r_reserve_meta["p2s_address"])
        v12_claim_raw = _safe_boxes(self.v12_claim_meta["p2s_address"])

        decoded_v12 = [decode_v12_vault_box(b, expected_r5_hex=self.expected_r5_hex) for b in v12_raw]
        valid_v12 = [v for v in decoded_v12 if v.get("valid_v12_layout")]
        for v in decoded_v12:
            for a in v.get("alerts", []):
                alerts.append(f"V12_BOX_{str(v.get('box_id', ''))[:8]}:{a}")

        total_v12_erg = sum(int(v["value_nanoerg"]) for v in valid_v12)
        total_v09_erg = sum(int(b.get("value", 0)) for b in v09_raw)
        total_v03r_erg = sum(int(b.get("value", 0)) for b in v03r_raw)

        best_height = max(heights, default=None)
        snap = {
            "ok": True,
            "network": "mainnet",
            "is_mainnet": True,
            "mainnet_rpc_live": len(valid_sources) > 0,
            "mainnet_vault_live": len(valid_v12) > 0,
            "mainnet_height": best_height,
            "consensus": {
                "dual_node_verified": dual_ok,
                "sources_reachable": len(valid_sources),
                "height_skew": height_skew,
                "primary": primary,
                "secondary": secondary,
                "explorer": explorer,
                "alerts": alerts,
                "invariants_clean": len(alerts) == 0,
            },
            "onchain_totals_nanoerg": {
                "v12_bank_vaults_count": len(valid_v12),
                "v12_bank_vaults_nanoerg": total_v12_erg,
                "v12_discount_claims_count": len(v12_claim_raw),
                "v09_acceptance_vaults_count": len(v09_raw),
                "v09_acceptance_vaults_nanoerg": total_v09_erg,
                "v03r_reserves_count": len(v03r_raw),
                "v03r_reserves_nanoerg": total_v03r_erg,
            },
            "live_vaults": decoded_v12,
            "contracts": self._contract_directory(),
            "checked_at": int(time.time()),
        }
        with self._lock:
            self._cached_scan = snap
        return json.loads(json.dumps(snap))

    def _contract_directory(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, label in (
            ("v12_autonomous_bank_vault.es", "v12_autonomous_bank_vault"),
            ("v12_discount_claim.es", "v12_discount_claim"),
            ("v09_acceptance_vault.es", "v09_acceptance_vault"),
            ("v03r_anti_omission_reserve.es", "v03r_anti_omission_reserve"),
            ("v03c_prepaid_channel.es", "v03c_prepaid_channel"),
        ):
            c = self._manifest["contracts"][key]
            out[label] = {
                "file": c["file"],
                "ergo_tree_bytes": c["ergo_tree_bytes"],
                "ergo_tree_blake2b256": c["ergo_tree_blake2b256"],
                "p2s_address": c["p2s_address"],
                "explorer_url": f"{ERGO_EXPLORER_WEB}/addresses/{c['p2s_address']}",
            }
        return out

    # ------------------------------------------------------------------
    # Real Mainnet V12 Genesis Transaction Builder (EIP-12 + Ergo Node)
    # ------------------------------------------------------------------

    def build_mainnet_v12_genesis_tx(
        self,
        *,
        owner_address: str,
        bank_hot_pubkey33: bytes,
        vault_funding_nanoerg: int,
        min_reserve_floor_nanoerg: int | None = None,
        max_single_bill_cap_nanoerg: int | None = None,
        max_aggregate_exposure_nanoerg: int | None = None,
        min_fee_bps: int = 50,
        max_drawdown_cap_nanoerg: int | None = None,
        avl_digest32: bytes | None = None,
        provided_utxos: list[dict[str, Any]] | None = None,
        creation_height: int | None = None,
    ) -> dict[str, Any]:
        """Build an exact, EIP-12 & Ergo 6.0.8 compatible unsigned Mainnet Genesis TX for V12 Bank Vault."""
        owner_pk33 = decode_mainnet_p2pk_address(owner_address)
        validate_pubkey(bank_hot_pubkey33)
        if owner_pk33 == bank_hot_pubkey33:
            raise ErgoMainnetError(
                "Two-key separation violation: ownerColdPk MUST be distinct from bankHotPk",
                error_code="E_TWO_KEY_VIOLATION",
            )

        fund = int(vault_funding_nanoerg)
        if fund < MIN_GENESIS_NANOERG:
            raise ErgoMainnetError(
                f"vault_funding_nanoerg ({fund}) below minimum {MIN_GENESIS_NANOERG} (0.2 ERG)",
                error_code="E_BELOW_MIN_GENESIS",
            )
        if fund > HARD_MAX_GENESIS_NANOERG:
            raise ErgoMainnetError(
                f"vault_funding_nanoerg ({fund}) exceeds hard single-genesis safety cap {HARD_MAX_GENESIS_NANOERG} (25 ERG)",
                error_code="E_EXCEEDS_GENESIS_CAP",
            )
        if not (50 <= int(min_fee_bps) <= 1000):
            raise ErgoMainnetError("min_fee_bps must be in 50..1000", error_code="E_INVALID_FEE_BPS")

        # Sensible conservative L1 risk defaults proportional to funded vault equity
        floor = int(min_reserve_floor_nanoerg) if min_reserve_floor_nanoerg is not None else max(100_000_000, fund // 5)
        single_cap = int(max_single_bill_cap_nanoerg) if max_single_bill_cap_nanoerg is not None else max(50_000_000, fund // 4)
        agg_cap = int(max_aggregate_exposure_nanoerg) if max_aggregate_exposure_nanoerg is not None else max(floor, (fund * 7) // 10)
        drawdown_cap = int(max_drawdown_cap_nanoerg) if max_drawdown_cap_nanoerg is not None else max(50_000_000, fund // 10)

        if floor >= fund or single_cap <= 0 or agg_cap < single_cap or drawdown_cap <= 0:
            raise ErgoMainnetError("inconsistent V12 risk parameters vs vault_funding_nanoerg", error_code="E_INVALID_RISK_PARAMS")

        # Determine real Mainnet creation height from live Mainnet quorum (secondary 6.0.8 -> explorer -> primary)
        height = creation_height
        if height is None:
            for probe in (
                lambda: self.fetch_node_info(self.secondary_url),
                self.fetch_explorer_state,
                lambda: self.fetch_node_info(self.primary_url),
            ):
                info = probe()
                if info.get("reachable") and isinstance(info.get("full_height"), int):
                    height = int(info["full_height"])
                    break
            if height is None:
                raise ErgoMainnetError("Ergo Mainnet RPC unreachable to fetch creationHeight", error_code="E_RPC_UNAVAILABLE")

        # Fetch real unspent Mainnet UTXOs on owner's address (or accept caller-supplied Nautilus EIP-12 UTXOs)
        utxos = list(provided_utxos) if provided_utxos is not None else self.fetch_unspent_boxes(owner_address, limit=50)
        if not utxos:
            raise ErgoMainnetError(
                f"No unspent Ergo Mainnet UTXOs found at {owner_address}. Fund this address with >= {(fund + DEFAULT_TX_FEE_NANOERG + MIN_CHANGE_BOX_NANOERG)/1e9:.4f} ERG first.",
                error_code="E_NO_MAINNET_UTXOS",
            )

        needed = fund + DEFAULT_TX_FEE_NANOERG
        selected: list[dict[str, Any]] = []
        total_in = 0
        # Prefer largest pure-ERG boxes first for minimal tx bytes
        ordered = sorted(utxos, key=lambda b: (len(b.get("assets") or []), -int(b.get("value", 0))))
        for b in ordered:
            selected.append(b)
            total_in += int(b.get("value", 0))
            if total_in >= needed:
                rem = total_in - needed
                if rem == 0 or rem >= MIN_CHANGE_BOX_NANOERG:
                    break

        if total_in < needed:
            raise ErgoMainnetError(
                f"Insufficient Mainnet ERG at {owner_address}: have {total_in} nanoERG, need {needed} nanoERG",
                error_code="E_INSUFFICIENT_MAINNET_ERG",
            )
        change_erg = total_in - needed
        if 0 < change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError(
                f"Remaining change {change_erg} nanoERG is below dust floor {MIN_CHANGE_BOX_NANOERG}; adjust funding amount slightly.",
                error_code="E_DUST_CHANGE",
            )

        # Preserve EVERY existing token on selected owner inputs in the change box (zero accidental token burn!)
        token_totals: dict[str, int] = {}
        for b in selected:
            for tok in b.get("assets") or []:
                tid = str(tok["tokenId"])
                token_totals[tid] = token_totals.get(tid, 0) + int(tok["amount"])
        if token_totals and change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError(
                "Selected UTXOs carry existing tokens requiring >= 0.001 ERG change box; leave at least 0.001 ERG change.",
                error_code="E_TOKEN_CHANGE_REQUIRED",
            )

        # Ergo EIP-4 singleton NFT minting rule: new tokenId == inputs[0].boxId
        bank_nft_id = str(selected[0]["boxId"])
        if len(bank_nft_id) != 64:
            raise ErgoMainnetError("invalid inputs[0].boxId length", error_code="E_INVALID_UTXO")

        keys66 = owner_pk33 + bytes(bank_hot_pubkey33)
        hashes64 = bytes.fromhex(self.expected_r5_hex)
        digest32 = bytes(avl_digest32) if avl_digest32 is not None else (b"\x00" * 32)
        if len(digest32) != 32:
            raise ErgoMainnetError("avl_digest32 must be 32 bytes", error_code="E_INVALID_DIGEST")

        v12_output = {
            "value": str(fund),
            "ergoTree": self.v12_vault_meta["ergo_tree_hex"],
            "assets": [{"tokenId": bank_nft_id, "amount": "1"}],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": sigma_coll_byte(keys66),
                "R5": sigma_coll_byte(hashes64),
                "R6": sigma_coll_long([floor, single_cap, agg_cap, int(min_fee_bps), drawdown_cap]),
                "R7": sigma_coll_long([0, 0, 0, 0]),
                "R8": sigma_coll_byte(digest32),
            },
        }
        fee_output = {
            "value": str(DEFAULT_TX_FEE_NANOERG),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        outputs = [v12_output]
        if change_erg > 0:
            outputs.append({
                "value": str(change_erg),
                "ergoTree": p2pk_ergo_tree_hex(owner_pk33),
                "assets": [{"tokenId": tid, "amount": str(amt)} for tid, amt in token_totals.items()],
                "creationHeight": height,
                "additionalRegisters": {},
            })
        outputs.append(fee_output)

        # EIP-12 expects full input box objects (with stringified values + extension: {})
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
        eip12_tx = {
            "inputs": eip12_inputs,
            "dataInputs": [],
            "outputs": outputs,
        }

        # Ergo Node /wallet/transaction/sign format uses integer values & boxId-only inputs
        node_outputs = [
            {
                **o,
                "value": int(o["value"]),
                "assets": [{"tokenId": t["tokenId"], "amount": int(t["amount"])} for t in o["assets"]],
            }
            for o in outputs
        ]
        node_unsigned_tx = {
            "inputs": [{"boxId": str(b["boxId"]), "extension": {}} for b in selected],
            "dataInputs": [],
            "outputs": node_outputs,
        }

        return {
            "ok": True,
            "schema": "valun-v12-mainnet-genesis-tx/1",
            "network": "mainnet",
            "creation_height": height,
            "bank_vault_nft_id": bank_nft_id,
            "v12_p2s_address": self.v12_vault_meta["p2s_address"],
            "v12_explorer_url": f"{ERGO_EXPLORER_WEB}/addresses/{self.v12_vault_meta['p2s_address']}",
            "summary": {
                "owner_cold_address": owner_address,
                "owner_cold_pubkey": owner_pk33.hex(),
                "bank_hot_pubkey": bank_hot_pubkey33.hex(),
                "inputs_selected": len(selected),
                "total_input_nanoerg": total_in,
                "vault_funding_nanoerg": fund,
                "change_nanoerg": change_erg,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
                "preserved_non_erg_tokens": len(token_totals),
                "risk_params_r6": {
                    "min_reserve_floor_nanoerg": floor,
                    "max_single_bill_cap_nanoerg": single_cap,
                    "max_aggregate_exposure_nanoerg": agg_cap,
                    "min_fee_bps": int(min_fee_bps),
                    "max_drawdown_cap_nanoerg": drawdown_cap,
                },
            },
            "eip12_unsigned_tx": eip12_tx,
            "ergo_node_unsigned_tx": node_unsigned_tx,
        }

    # ------------------------------------------------------------------
    # Live Mainnet Pre-Validation (`/transactions/check`) & Dual-Node Broadcast
    # ------------------------------------------------------------------

    def check_signed_tx(self, signed_tx: dict[str, Any]) -> dict[str, Any]:
        """Dry-run validate a signed Mainnet TX against real Ergo Mainnet `/transactions/check` (no broadcast)."""
        nodes = [u for u in (self.secondary_url, self.primary_url) if u]
        if not nodes:
            raise ErgoMainnetError("no Mainnet RPC URL configured", error_code="E_RPC_UNAVAILABLE")
        body = json.dumps(signed_tx).encode("utf-8")
        last_err: dict[str, Any] | None = None
        for url in nodes:
            try:
                tx_id = self._http_req(f"{url}/transactions/check", method="POST", body=body)
                return {"ok": True, "valid": True, "tx_id": str(tx_id), "node": url}
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")
                return {"ok": False, "valid": False, "status": exc.code, "detail": detail, "node": url}
            except Exception as exc:
                last_err = {"ok": False, "valid": False, "error": str(exc), "node": url}
        return last_err or {"ok": False, "valid": False, "detail": "all Mainnet nodes unreachable"}

    def broadcast_signed_tx(self, signed_tx: dict[str, Any]) -> dict[str, Any]:
        """Validate via `/transactions/check`, then broadcast signed TX to BOTH Mainnet full nodes."""
        chk = self.check_signed_tx(signed_tx)
        if not chk.get("valid"):
            raise ErgoMainnetError(
                f"Mainnet /transactions/check rejected signed TX: {chk.get('detail')}",
                error_code="E_TX_CHECK_FAILED",
            )
        body = json.dumps(signed_tx).encode("utf-8")
        results: dict[str, Any] = {}
        tx_id = chk.get("tx_id")
        for label, url in (("primary", self.primary_url), ("secondary", self.secondary_url)):
            if not url:
                continue
            try:
                res = self._http_req(f"{url}/transactions", method="POST", body=body)
                results[label] = {"ok": True, "tx_id": str(res), "url": url}
                tx_id = str(res)
            except urllib.error.HTTPError as exc:
                results[label] = {"ok": False, "status": exc.code, "detail": exc.read().decode("utf-8", errors="replace")}
            except Exception as exc:
                results[label] = {"ok": False, "error": str(exc)}
        if not any(r.get("ok") for r in results.values()):
            raise ErgoMainnetError(f"Mainnet broadcast failed on all nodes: {results}", error_code="E_BROADCAST_FAILED")
        # Invalidate UTXO scan cache so next /bank/mainnet reflects incoming confirmation immediately
        with self._lock:
            self._last_scan = -1e9
        return {
            "ok": True,
            "network": "mainnet",
            "tx_id": tx_id,
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{tx_id}",
            "node_results": results,
        }
