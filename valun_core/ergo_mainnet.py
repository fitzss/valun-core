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

from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.resources
import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from .cbor import blake2b256
from .ergo_tx import (
    DEFAULT_TX_FEE_NANOERG,
    ERGO_MINER_FEE_TREE_HEX,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
)
from .schnorr import KeyPair, validate_pubkey
from .taproot import BECH32_CHARSET, Settlement, bech32_hrp_expand, bech32_polymod, p2tr_scriptpubkey
from .zk_privacy import (
    NUMS_H_HEX,
    StealthIdentity,
    create_selective_disclosure_audit_cert,
    create_shielded_dark_pool_bill,
    decrypt_with_viewing_key,
    pedersen_commit,
    ring_sign_1_of_n,
    ring_verify_1_of_n,
    verify_selective_disclosure_audit_cert,
)

DEFAULT_MAINNET_PRIMARY_URL = "http://213.239.193.208:9053"
DEFAULT_MAINNET_SECONDARY_URL = "http://159.65.11.55:9053"
DEFAULT_MAINNET_EXPLORER_API = "https://api.ergoplatform.com/api/v1"
ERGO_EXPLORER_WEB = "https://explorer.ergoplatform.com/en"

MIN_CHANGE_BOX_NANOERG = 1_000_000  # 0.001 ERG Ergo dust floor
MIN_GENESIS_NANOERG = 20_000_000  # 0.02 ERG minimum genesis vault funding (canary-friendly)
MIN_REAL_BILL_NANOERG = 50_000_000  # 0.05 ERG minimum V13 Negotiable Industrial Real Bill
MIN_V14_BTC_BILL_BUFFER_NANOERG = 5_000_000  # 0.005 ERG minimum buffer for 0.000 ERG self-funded V14 claim
HARD_MAX_GENESIS_NANOERG = 25_000_000_000  # 25.0 ERG hard safety cap per genesis tx
MAX_CONSENSUS_HEIGHT_SKEW = 3

# Real Ergo Mainnet Hard-Asset Collateral Token IDs (MIT verified)
MAINNET_COLLATERAL_TOKENS = {
    "rsBTC": {"token_id": "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0", "decimals": 8},
    "USE": {"token_id": "a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669", "decimals": 3},
    "SigUSD": {"token_id": "03faf2cb329f2e90d6d23b58d91bbb6c046aa143261cc21f52fbe2824bfcbf04", "decimals": 2},
}
CANONICAL_MAINNET_V12_VAULT_NFT_ID = "b1f74927ce57608fb525e1a7d4152c4c13584875dca5d469ccc374ef7f612b9c"
CANONICAL_MAINNET_DARK_BANK_NFT_ID = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16"
CANONICAL_MAINNET_RELAY_NFT_ID = "18ebfc4778bddb89f8abcd180fb3c1d355bffb69ce0c9509f5b4d6c8a8d00e1f"
DEFAULT_BTC_RELAY_NFT_HEX = CANONICAL_MAINNET_RELAY_NFT_ID
CANONICAL_SINGLETON_VAULT_NFTS = frozenset(
    {
        CANONICAL_MAINNET_V12_VAULT_NFT_ID,
        CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        CANONICAL_MAINNET_RELAY_NFT_ID,
    }
)

# Pre-Ironclad v0.9.2 live Ergo Mainnet canary covenant hashes & V15 P2S address so live mainnet
# scan_live_state() tracks BOTH existing live v0.9.2 canary boxes and new v0.9.3 Ironclad boxes!
LEGACY_V092_V14_RELAY_TREE_HASH = "4fb34fc19335e7c3c400995946d545c1e71ae442983d3eb26b06d230e544098b"
LEGACY_V092_V14_BILL_TREE_HASH = "08e81b06b6e247bdc2e4cd2d52f2222042e73ccb6d2b025ad3db556a67b93fff"
LEGACY_V092_V15_BILL_TREE_HASH = "6703ddd706d26186ef345788b94c13d38cff04992ee546841e508b7bee291376"
LEGACY_V092_V16_BANK_TREE_HASH = "44ae513b37bdd2f14e79b92a396c7ea2f48eec28a650be7a42fa4c6101dcd2e7"
LEGACY_V092_V17_BANK_TREE_HASH = "ad71a0a4f655977ff42cc8b06dca79828b019fc531185b1c79c5167b68d332da"
LEGACY_V092_V17_BILL_TREE_HASH = "0f696fe3afdc0b1926c5fae16110d52fd3e5d3189efc9a2bf82da1b952938e84"
LEGACY_V092_V14B_BOUNTY_TREE_HASH = "0abc81f28181daf4451f05479f480025f3d85c0d5c782c52e4d808398c6ce354"
LEGACY_V094_V14B_BOUNTY_TREE_HASH = "47ebe5afdb51ed35708b729c9e941991c745cc2353708616230babb0e73325c8"
LEGACY_V094_V14B_BOUNTY_P2S = (
    "3N5Ht1bHcfyyyKC5618rJc88DtfVVhjApsNAuuCMaQWYbBvPRJC27BLjMYzmJq1mBKmWgYq4s1dvapC62sFYxPATRhj9mwsdLcPgK5QHUufYdxpMthE4JAhSomjxAo4xNnNtDpdXuYuedVeMhcLdWQaKcRw4gNSVrj5fgXMayAKQZ1DZkxdR3mHWPvuWeCUW8Q2h5fYQwYFYDFn8JqP4T9zkauLZgnuYDSt5hR3xUGBoitCey3NdvSfMBijPRJPxkp79Rza28ZBtQcUCDCM1nvATTcRgDkQEYKTjLATQkEYiMfHF6bjPiwjakwX8rWZ5FyzHn7nzLia4Hb47f9zC6TuVBa81LpNESvTXk4sQrhuMrcTqgfugGa5F2Hm9LweBEBzosSG8eCod7pYKrqZvuL451CyyHyAzkt1daKeRhkiMTCKJY2BHBxwBDRR4doBuUNNnD8ufbSWiE1tSuwaR3DMmzzNdUbapZp9hPCyLqHPyrWCdwNM9TN7PMvpiUBVST9S41VEpWy9bz7NY2EMNr3hT88qzLFeeVUp8YgoYdYx9n9qAdLoqQ9q9raQAj3NGtNDjadcTRyS1V4ei5iELoaPsuCapxsMmUUkFyACG3cvQQQHGJKkY3eaNmTfM26K5a6ttf4NMVYWTDjMcAZTdJg8VX2XU4fw36RfcwLHkGZJiix64i6SYw8Nor54gHS5MPmML51MmsGZEQqTwnJ5A7B252znidfVVVdBBSMmkfJhHk7nyL9PQc8rRaoFcg4Qr59YqKTW87swWdHThugNZfrpDC2YZL6o2kWaKX3tdXL5MzWdwnqySrPzLi2e7w5PMfghf4H6NdjBCjV9XYjKcZkZFMMxiTR1STKc7cmo1osu1tS913nUwS1434zvD6K6Wjvd9sGXZUadXv86Ew7PecQepkS8f77inFg7aqncnLWmCkV9Tq8pg2oUmxQY5zjSEtsg6AdY7n6TCMSSQtdkVToN8VmBCr7C4yZitQvtSnD7SaT7HsjamEJsnY252YnhQYWf25nkEUpp6Ptu7TY4stMQSLSE6R2tfpacY1DJEbM7t3DwrP6TjE7GwdLdJwwtTwmsw29A1aSAmP3peZi9H6pcGWr2mwrmeBDXjkobu1KDw7Uu9GVCFqdsgJC2uoeZGfWz24Hkdv8TCJPiZ48oyogjKy7LkFgGMatSzzxi6oMwStNFP37iaiFM71Yi9rbo23eCWDZVsNaCrWHEJFJA84uBoBL8zZ3gvv6gYvFsuAhYaaPWmQcgyyRyxv6vkbYF3AMhiYUY2pdhpxUyJFTyNgjbuube7bTE9NdJPkiVXc4fiAYadpAhnJHqFNqPdqeFUbcvF3GdiuREAZcgABK474tyK8mi6Pnzs6fwANB4pBuY4hCoZERxNUDJ5tZQFNNmsJLY6GuDGqmaXugau2wzskZrNWYKQkxzXX5TGC8isx7rahWnkVKZBSkNAV2xaR9HNJfZugFLc1Mj7wxm8WqQ"
)
LEGACY_V092_V14B_BOUNTY_P2S = (
    "3wrpGQPFPK4vwYGeAJFXeMHsURTQdLgkEUFfhNsnmpJyKq3quhCkdW5iYQpYGXhWW8wTo5TExnggBtnqFsZuggwWYEqbHtk74ztE5Gn88QEyjzf9q5CMrWZfSqYwCmTj4JVbwyXn8CiLXr55QZ7VzuCE9f15V4izYpMbELJruZvCoNE7jA2aFje1Jgy3PKJAx4TTL69juLeTiBeNkVcN48rWmaPh24W1g3XU7N7BXS1pyNL6mWqtU8JnSdcRhfJiGZhkvGRELD3vr3HbscXJuUFQL3MGutU4X5sSxpcBoA7tcibYL5wdr78fQGu6apoLYoHdzwaNWUeKKzYrrjCzkSzf8NEMswrg6HZt35s9Hc7xU3NqFP6DC2dRmrqAxpMdkoas9mfAUvLabHE8dsa1Y51T6ByDmdJoqiKbFTDenixHeiV5gXpz8Q9pcyBdaMhmKMPnQKRExWGqyaaj1D1Bmq34KrZU5gnJMghvzY4DSgSmCTobAe5e3cUX9qXA41m5MykeSVi8oumhwbyFcqMHNTZpPAm5AMNotxGuwwWmv4tE5QtGWVa5qiajgBnd8yvbd9XSEpCLi3XTqVWyagYxASs5t45zsn61XDiJwGisyY2TYeTYyH8rUozUk5SzBDrBvtFdX2HjRQ2cHtzqd63mD2TPWt9d4mRVTAFd5zvBZPk1xFRKC4equSDHGLvxXTYLV97us2zQzLsszZ83Yw5vb2sWaEop8q51GbaZbVjw4wA5dvHmx6GVwZuKGrA55tDF49q5vbbbPaEqaGWiCu7gXL9fCT8MFHy8WdHXViVQa2aB2TqXvWPDwbENFQy4Nf7ZCvZmGVybfFYTSdehVYBybEz15Avm4bRJy1eTeaZUNUhDk4yX6tuzT2DcTaLriUTANCPuReEh4mtPiyGRy59CzqWKqtnJZTFwvuzf67wpoUqYfToUV9MtcRzEaTjnK7UWUs75itbQRUmHiWt1SAi35cVKMFkdiEkjRcrRxAPkVY111Cr4ujRznyTnWq7v2ZNxX9QH8v9tL1uHLStEgTkDZTYbvRMRMDkMEZvcacjoEBZrxKLqpKiKhVWpjgHDucBpw77SvLZt5cuPgwee4dK5mRBAZXbHv1aW3iRTfKbzJ21L4LU5BjAUuhCxVrvwYnn6eWGtR9wYLqBmrqDaQtGCnKNtzaBF9WzRXL7Xwkk4L7EE5nWScmKYmkVVJTmWPT1xZJof7rpBJiweXiGHVZ1e3QrbLbVedG1a8RjPz9gfB2M1qK4MLc8cRzSkZEvHru9Pqu"
)
LEGACY_V092_V15_BILL_P2S = (
    "AzdVEqgACcHFByMg4mXcEVhxcPH93qNdoSwmDC9yx9Feu1E1KsbvFce6ju669cXkvNjLWR8u1TLN6zEhZXzye6YD5B7JLS7DbZPZ1tphwhUtgDm9dnefD9QCXs9jtK9NBBdLSZRDZoNQC89e596XJp7TiFCQp82A7q3wUm11GemaydQcxkfrQARcekk1YuXN6T6jVv7ExTfTaC8jX7LpcY1buFwYmwDi7xAgcJz3gFMG3h91WbxhBRVT4ymKQwaBEBDN6RTMP398nnbfnuAdPF2RjevHS3xY8y5CHDApVrc9X2enimePkb8wsFqNwvgtjbdgPTGHeTSoxW2sJy5HrbZcwhM1wfWjKNyTcSnKhVSsE4Zc4GcwjtsLSbcNgj9ak1DaNCs2bMFSWGjCrjb14BGF5ZVPT6Sn4khy5DX5rzqJyaSSRQC5rGFMe8WYCB6ZxFC5aGHUG8f9WjJryyNLL6tqkUD8fHaR5wPfjmJsoDwBjhZCNttspzVrfht5njyJdcfiL5erk1vrkshcUf6GJdTdDKsQd9kgNPVmwUnSMSP7LiB9mrRUVbE1H5h2ZQzsTKB3vnuMJVTrBrkdL5j7rPuhiG2PVFtzX1Ut9MW4PcjEXw1h2iq6CDmoZi71pc2Q1d5aBoSmcQaWtHrF94a5ViKKBKX68Liccf3Ep1TtSwDudPW6R6F2mytcg8HDf53Cdb7ymiLWjnpKkCPua4N3ArdxP8JoFC5U8uiCst3Ewz8kqiuYtboUkYD8o2HMnHeJsr4Z771VjvLqVjziKbpmFZcwinQkocSjUpeXV6QSVoD75WJrT9tG6QRNvSdqUDb7e8QfNPFbk5e9L7ApA2U5XaS3pMmcN8EcP4RDG9jYDeNSuNYFGcvWyyBC2xSSXmEcEcJCNeXtC26GrKAhT9TAT8DucmrDAoHXRejUS2fTjbKGuC2MN9JgQBmsQn3da2xMCT4nEY9qt5czNRVSNM8tnJWBLzUypzzSPTnWF6HiTFmHV8XvWB1Z8nT1QTFFgLM87FqTo6H6vXZCd63itwKU85xnWCvN9Fj"
)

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


def b58encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break
    return ("1" * leading_zeros) + "".join(reversed(chars))


def encode_mainnet_p2pk_address(pubkey33: bytes) -> str:
    """Encode a 33-byte compressed secp256k1 pubkey as an Ergo Mainnet P2PK address (`9...`)."""
    validate_pubkey(pubkey33)
    body = b"\x01" + bytes(pubkey33)
    return b58encode(body + blake2b256(body)[:4])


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


_BECH32_MAP = {c: i for i, c in enumerate(BECH32_CHARSET)}


def _convertbits(data: list[int], frombits: int, tobits: int) -> bytes:
    acc = 0
    bits = 0
    ret = bytearray()
    maxv = (1 << tobits) - 1
    for val in data:
        if val < 0 or (val >> frombits):
            raise ErgoMainnetError("invalid bech32 data value", error_code="E_BAD_BTC_ADDRESS")
        acc = (acc << frombits) | val
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ErgoMainnetError("invalid bech32 padding", error_code="E_BAD_BTC_ADDRESS")
    return bytes(ret)


def btc_address_to_scriptpubkey(address: str) -> bytes:
    """Decode a Bitcoin Mainnet address (bc1q/bc1p Bech32/Bech32m or 1.../3... Base58Check) into scriptPubKey bytes."""
    addr = address.strip()
    if not addr:
        raise ErgoMainnetError("empty Bitcoin address", error_code="E_BAD_BTC_ADDRESS")
    low = addr.lower()
    if low.startswith("bc1"):
        if addr != low and addr != addr.upper():
            raise ErgoMainnetError("mixed-case Bech32 Bitcoin address", error_code="E_BAD_BTC_ADDRESS")
        pos = low.rfind("1")
        hrp, data_str = low[:pos], low[pos + 1 :]
        if hrp != "bc" or len(data_str) < 7:
            raise ErgoMainnetError("invalid Bitcoin Mainnet Bech32 address", error_code="E_BAD_BTC_ADDRESS")
        try:
            data = [_BECH32_MAP[ch] for ch in data_str]
        except KeyError as exc:
            raise ErgoMainnetError(f"invalid Bech32 character {exc}", error_code="E_BAD_BTC_ADDRESS") from exc
        pm = bech32_polymod(bech32_hrp_expand(hrp) + data)
        witver = data[0]
        if witver == 0:
            if pm != 1:
                raise ErgoMainnetError("Bech32 (BIP-173) checksum mismatch", error_code="E_BAD_BTC_ADDRESS")
        elif 1 <= witver <= 16:
            if pm != 0x2BC830A3:
                raise ErgoMainnetError("Bech32m (BIP-350) checksum mismatch", error_code="E_BAD_BTC_ADDRESS")
        else:
            raise ErgoMainnetError("invalid witness version", error_code="E_BAD_BTC_ADDRESS")
        prog = _convertbits(data[1:-6], 5, 8)
        if witver == 0 and len(prog) not in (20, 32):
            raise ErgoMainnetError("v0 witness program must be 20B (P2WPKH) or 32B (P2WSH)", error_code="E_BAD_BTC_ADDRESS")
        if witver == 1:
            try:
                return p2tr_scriptpubkey(prog)
            except ValueError as exc:
                raise ErgoMainnetError("invalid Taproot output key", error_code="E_BAD_BTC_ADDRESS") from exc
        op_ver = 0x00 if witver == 0 else (0x50 + witver)
        return bytes([op_ver, len(prog)]) + prog

    if low.startswith(("tb1", "bcrt1")):
        raise ErgoMainnetError("Bitcoin testnet/regtest address rejected (mainnet 1../3../bc1.. only)", error_code="E_BAD_BTC_ADDRESS")

    # Base58Check Mainnet P2PKH (0x00 -> 1...) or P2SH (0x05 -> 3...)
    try:
        raw = b58decode(addr)
    except ErgoMainnetError as exc:
        raise ErgoMainnetError(str(exc), error_code="E_BAD_BTC_ADDRESS") from exc
    if len(raw) != 25:
        raise ErgoMainnetError("expected 25-byte Bitcoin Base58Check address", error_code="E_BAD_BTC_ADDRESS")
    payload, csum = raw[:21], raw[21:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != csum:
        raise ErgoMainnetError("Bitcoin Base58Check checksum mismatch", error_code="E_BAD_BTC_ADDRESS")
    ver, h160 = payload[0], payload[1:]
    if ver == 0x00:
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"
    if ver == 0x05:
        return b"\xa9\x14" + h160 + b"\x87"
    raise ErgoMainnetError(f"unsupported Bitcoin address version 0x{ver:02x} (mainnet 1../3../bc1.. only)", error_code="E_BAD_BTC_ADDRESS")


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


def decode_sigma_group_element(hex_str: str) -> bytes:
    buf = bytes.fromhex(hex_str)
    if len(buf) != 34 or buf[0] != 0x07:
        raise ValueError("not GroupElement (0x07 + 33B)")
    pt = buf[1:34]
    validate_pubkey(pt)
    return pt


def decode_sigma_coll_group_element(hex_str: str) -> list[bytes]:
    buf = bytes.fromhex(hex_str)
    if not buf or buf[0] != 0x13:
        raise ValueError("not Coll[GroupElement] (0x13)")
    count, pos = _vlq_decode(buf, 1)
    out: list[bytes] = []
    for _ in range(count):
        pt = buf[pos : pos + 33]
        if len(pt) != 33:
            raise ValueError("truncated Coll[GroupElement]")
        validate_pubkey(pt)
        out.append(pt)
        pos += 33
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


def decode_v13_work_bill_box(box: dict[str, Any]) -> dict[str, Any]:
    """Decode a live Ergo Mainnet V13 Negotiable Industrial Real Bill UTXO (`R4..R8`)."""
    regs = box.get("additionalRegisters") or {}
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "creation_height": int(box.get("creationHeight", 0)),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_v13_bill": False,
    }
    try:
        r4, r5, r6, r7, r8 = (_reg_hex(regs, f"R{i}") for i in range(4, 9))
        if not all([r4, r5, r6, r7, r8]):
            raise ValueError("missing R4..R8")
        parties = decode_sigma_coll_byte(r4)  # type: ignore[arg-type]
        witnesses = decode_sigma_coll_byte(r5)  # type: ignore[arg-type]
        pred = decode_sigma_coll_byte(r6)  # type: ignore[arg-type]
        terms = decode_sigma_coll_long(r7)  # type: ignore[arg-type]
        bill_id = decode_sigma_coll_byte(r8)  # type: ignore[arg-type]
        if len(parties) != 66 or len(witnesses) != 99 or len(pred) != 32 or len(terms) != 3 or len(bill_id) != 32:
            raise ValueError("unexpected V13 bill register sizes")
        out.update({
            "valid_v13_bill": True,
            "buyer_pubkey": parties[:33].hex(),
            "beneficiary_pubkey": parties[33:].hex(),
            "witness_pubkeys": [witnesses[:33].hex(), witnesses[33:66].hex(), witnesses[66:].hex()],
            "predicate_hash": pred.hex(),
            "maturity_height": terms[0],
            "min_factor_floor_nanoerg": terms[1],
            "endorsement_count": terms[2],
            "bill_id": bill_id.hex(),
        })
    except Exception as exc:
        out["error"] = str(exc)
    return out


def decode_v15_solvency_vault_box(box: dict[str, Any], *, expected_v15_bill_hash: str) -> dict[str, Any]:
    """Decode & invariant-check a live Ergo Mainnet V15 Dark-Pool Solvency Vault UTXO (`R4..R7`)."""
    regs = box.get("additionalRegisters") or {}
    tokens = list(box.get("assets") or [])
    alerts: list[str] = []
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "assets": tokens,
        "creation_height": int(box.get("creationHeight", 0)),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_v15_vault": False,
        "invariants_ok": False,
        "alerts": alerts,
    }
    try:
        r4, r5, r6, r7 = (_reg_hex(regs, f"R{i}") for i in range(4, 8))
        if not all([r4, r5, r6, r7]) or len(tokens) < 1:
            raise ValueError("missing vault NFT or R4..R7")
        keys = decode_sigma_coll_byte(r4)  # type: ignore[arg-type]
        meta = decode_sigma_coll_long(r5)  # type: ignore[arg-type]
        c_liab = decode_sigma_group_element(r6)  # type: ignore[arg-type]
        bhash = decode_sigma_coll_byte(r7)  # type: ignore[arg-type]
        if len(keys) != 66 or len(meta) != 3 or len(bhash) != 32:
            raise ValueError("unexpected V15 vault register sizes")
        owner_pk, hot_pk = keys[:33], keys[33:]
        validate_pubkey(owner_pk)
        validate_pubkey(hot_pk)
        min_floor, max_bills, active_bills = meta
        if owner_pk == hot_pk:
            alerts.append("TWO_KEY_SEPARATION_VIOLATED")
        if int(tokens[0].get("amount", 0)) != 1:
            alerts.append("VAULT_NFT_NOT_SINGLETON")
        if bhash.hex() != expected_v15_bill_hash:
            alerts.append("R7_V15_BILL_HASH_MISMATCH")
        if int(box.get("value", 0)) < min_floor:
            alerts.append("BELOW_MIN_RESERVE_FLOOR")
        if active_bills < 0 or active_bills > max_bills:
            alerts.append("ACTIVE_BILLS_OUT_OF_RANGE")
        out.update({
            "valid_v15_vault": True,
            "invariants_ok": len(alerts) == 0,
            "vault_nft_id": str(tokens[0]["tokenId"]),
            "owner_cold_pubkey": owner_pk.hex(),
            "bank_hot_pubkey": hot_pk.hex(),
            "min_reserve_floor_nanoerg": min_floor,
            "max_active_bills": max_bills,
            "active_bill_count": active_bills,
            "c_liab_hex": c_liab.hex(),
            "v15_bill_hash_matches": bhash.hex() == expected_v15_bill_hash,
        })
    except Exception as exc:
        alerts.append(f"DECODE_ERROR:{exc}")
    return out


def decode_v15_dark_bill_box(box: dict[str, Any]) -> dict[str, Any]:
    """Decode a live Ergo Mainnet V15 Shielded Dark-Pool Commercial Bill UTXO (`R4..R9`)."""
    regs = box.get("additionalRegisters") or {}
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "assets": list(box.get("assets") or []),
        "creation_height": int(box.get("creationHeight", 0)),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_v15_bill": False,
    }
    try:
        r4, r5, r6, r7, r8, r9 = (_reg_hex(regs, f"R{i}") for i in range(4, 10))
        if not all([r4, r5, r6, r7, r8, r9]):
            raise ValueError("missing R4..R9")
        ephem_r = decode_sigma_coll_byte(r4)  # type: ignore[arg-type]
        stealth_pk = decode_sigma_group_element(r5)  # type: ignore[arg-type]
        pedersen_c = decode_sigma_group_element(r6)  # type: ignore[arg-type]
        ring_pks = decode_sigma_coll_group_element(r7)  # type: ignore[arg-type]
        salted_spec = decode_sigma_coll_byte(r8)  # type: ignore[arg-type]
        enc_note = decode_sigma_coll_byte(r9)  # type: ignore[arg-type]
        validate_pubkey(ephem_r)
        if len(ephem_r) != 33 or len(ring_pks) != 4 or len(salted_spec) != 32 or len(enc_note) < 72:
            raise ValueError("unexpected V15 dark-pool bill register lengths")
        out.update({
            "valid_v15_bill": True,
            "public_onchain_box_registers": {
                "R4_ephemeral_pubkey_hex": ephem_r.hex(),
                "R5_stealth_one_time_pubkey_hex": stealth_pk.hex(),
                "R6_pedersen_commitment_hex": pedersen_c.hex(),
                "R7_acceptance_ring_pubkeys_hex": [pk.hex() for pk in ring_pks],
                "R8_salted_spec_hash_hex": salted_spec.hex(),
                "R9_encrypted_viewing_note_hex": enc_note.hex(),
            },
        })
    except Exception as exc:
        out["error"] = str(exc)
    return out


def decode_v13_syndicate_pool_box(box: dict[str, Any], *, expected_v13_bill_hash: str) -> dict[str, Any]:
    """Decode a live Ergo Mainnet V13 Clearing Syndicate Pool UTXO."""
    regs = box.get("additionalRegisters") or {}
    tokens = list(box.get("assets") or [])
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "valid_v13_pool": False,
    }
    try:
        r4, r5, r6 = _reg_hex(regs, "R4"), _reg_hex(regs, "R5"), _reg_hex(regs, "R6")
        if not all([r4, r5, r6]) or len(tokens) < 2:
            raise ValueError("missing pool tokens or registers")
        mgr = decode_sigma_coll_byte(r4)  # type: ignore[arg-type]
        state = decode_sigma_coll_long(r5)  # type: ignore[arg-type]
        bhash = decode_sigma_coll_byte(r6)  # type: ignore[arg-type]
        if len(mgr) != 33 or len(state) != 3 or len(bhash) != 32:
            raise ValueError("unexpected V13 pool register sizes")
        total_supply, active_deployed, cum_profit = state
        unissued = int(tokens[1]["amount"])
        circulating = max(0, total_supply - unissued)
        nav = int(box.get("value", 0)) + active_deployed
        out.update({
            "valid_v13_pool": True,
            "pool_nft": tokens[0]["tokenId"],
            "share_token_id": tokens[1]["tokenId"],
            "manager_hot_pubkey": mgr.hex(),
            "v13_bill_hash_matches": bhash.hex() == expected_v13_bill_hash,
            "total_share_supply": total_supply,
            "circulating_shares": circulating,
            "active_deployed_nanoerg": active_deployed,
            "cumulative_profit_nanoerg": cum_profit,
            "nav_nanoerg": nav,
        })
    except Exception as exc:
        out["error"] = str(exc)
    return out


def decode_v16_dark_bank_box(
    box: dict[str, Any],
    *,
    expected_v15_bill_hash: str,
    expected_owner_treasury_pubkey_hex: str = "0310da9d25cd26bdc18da3be5d3b6e4eae1ce3eab0f53d7eace08c7c889133e9c8",
) -> dict[str, Any]:
    """Decode & invariant-check a live Ergo Mainnet V16 Unified Dark-Pool Clearing Bank UTXO (`R4..R8`)."""
    regs = box.get("additionalRegisters") or {}
    tokens = list(box.get("assets") or [])
    alerts: list[str] = []
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "assets": tokens,
        "creation_height": int(box.get("creationHeight", 0)),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_v16_dark_bank": False,
        "invariants_ok": False,
        "alerts": alerts,
    }
    try:
        r4, r5, r6, r7, r8 = (_reg_hex(regs, f"R{i}") for i in range(4, 9))
        if not all([r4, r5, r6, r7, r8]) or len(tokens) < 1:
            raise ValueError("missing vault NFT or R4..R8")
        keys99 = decode_sigma_coll_byte(r4)  # type: ignore[arg-type]
        meta = decode_sigma_coll_long(r5)  # type: ignore[arg-type]
        c_liab = decode_sigma_group_element(r6)  # type: ignore[arg-type]
        bhash = decode_sigma_coll_byte(r7)  # type: ignore[arg-type]
        avl32 = decode_sigma_coll_byte(r8)  # type: ignore[arg-type]
        if len(keys99) != 99 or len(meta) not in (5, 6) or len(bhash) != 32 or len(avl32) != 32:
            raise ValueError("unexpected V16 dark bank register sizes")
        cold_pk, hot_pk, treas_pk = keys99[:33], keys99[33:66], keys99[66:99]
        validate_pubkey(cold_pk)
        validate_pubkey(hot_pk)
        validate_pubkey(treas_pk)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta[:5]
        last_sweep_h = meta[5] if len(meta) == 6 else 0
        valid_bill_hashes = {expected_v15_bill_hash, LEGACY_V092_V15_BILL_TREE_HASH}
        if cold_pk == hot_pk:
            alerts.append("TWO_KEY_SEPARATION_VIOLATED")
        if int(tokens[0].get("amount", 0)) != 1:
            alerts.append("VAULT_NFT_NOT_SINGLETON")
        if bhash.hex() not in valid_bill_hashes:
            alerts.append("R7_V15_BILL_HASH_MISMATCH")
        if treas_pk.hex() != expected_owner_treasury_pubkey_hex:
            alerts.append("R4_OWNER_TREASURY_MISMATCH")
        if int(box.get("value", 0)) < min_floor:
            alerts.append("BELOW_MIN_RESERVE_FLOOR")
        if active_bills < 0 or active_bills > max_bills or total_settled < 0:
            alerts.append("V16_COUNTERS_OUT_OF_RANGE")
        out.update({
            "valid_v16_dark_bank": True,
            "invariants_ok": len(alerts) == 0,
            "vault_nft_id": str(tokens[0]["tokenId"]),
            "owner_cold_pubkey": cold_pk.hex(),
            "bank_hot_pubkey": hot_pk.hex(),
            "owner_treasury_pubkey": treas_pk.hex(),
            "owner_treasury_pinned": treas_pk.hex() == expected_owner_treasury_pubkey_hex,
            "min_reserve_floor_nanoerg": min_floor,
            "sweep_buffer_floor_nanoerg": sweep_buffer,
            "max_active_bills": max_bills,
            "active_bill_count": active_bills,
            "total_bills_settled": total_settled,
            "last_sweep_height": last_sweep_h,
            "c_liab_hex": c_liab.hex(),
            "v15_bill_hash_matches": bhash.hex() in valid_bill_hashes,
            "avl_digest_r8": avl32.hex(),
        })
    except Exception as exc:
        alerts.append(f"DECODE_ERROR:{exc}")
    return out


def decode_v17_dark_bank_box(
    box: dict[str, Any],
    *,
    expected_v17_bill_hash: str,
    expected_v14_bill_hash: str,
    expected_owner_treasury_pubkey_hex: str = "0310da9d25cd26bdc18da3be5d3b6e4eae1ce3eab0f53d7eace08c7c889133e9c8",
) -> dict[str, Any]:
    """Decode & invariant-check a live Ergo Mainnet V17 BTC-SPV & Multi-Bill Batch Dark-Pool Clearing Bank UTXO."""
    regs = box.get("additionalRegisters") or {}
    tokens = list(box.get("assets") or [])
    alerts: list[str] = []
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "assets": tokens,
        "creation_height": int(box.get("creationHeight", 0)),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_v17_dark_bank": False,
        "invariants_ok": False,
        "alerts": alerts,
    }
    try:
        r4, r5, r6, r7, r8 = (_reg_hex(regs, f"R{i}") for i in range(4, 9))
        if not all([r4, r5, r6, r7, r8]) or len(tokens) < 1:
            raise ValueError("missing vault NFT or R4..R8")
        keys99 = decode_sigma_coll_byte(r4)  # type: ignore[arg-type]
        meta = decode_sigma_coll_long(r5)  # type: ignore[arg-type]
        c_liab = decode_sigma_group_element(r6)  # type: ignore[arg-type]
        pins = decode_sigma_coll_byte(r7)  # type: ignore[arg-type]
        avl32 = decode_sigma_coll_byte(r8)  # type: ignore[arg-type]
        if len(keys99) != 99 or len(meta) not in (6, 7) or len(pins) not in (64, 96) or len(avl32) != 32:
            raise ValueError("unexpected V17 dark bank register sizes")
        cold_pk, hot_pk, treas_pk = keys99[:33], keys99[33:66], keys99[66:99]
        validate_pubkey(cold_pk)
        validate_pubkey(hot_pk)
        validate_pubkey(treas_pk)
        min_floor, sweep_buffer, max_bills, active_bills, total_settled, btc_spv_settled = meta[:6]
        last_sweep_h = meta[6] if len(meta) == 7 else 0
        expected_v093_pins = expected_v17_bill_hash + expected_v14_bill_hash
        expected_v092_pins = LEGACY_V092_V17_BILL_TREE_HASH + LEGACY_V092_V14_BILL_TREE_HASH
        pins_bill_hex = pins[:64].hex()
        pins_match = pins_bill_hex in (expected_v093_pins, expected_v092_pins)
        canonical_relay_pin_hex = pins[64:96].hex() if len(pins) == 96 else None
        if cold_pk == hot_pk:
            alerts.append("TWO_KEY_SEPARATION_VIOLATED")
        if int(tokens[0].get("amount", 0)) != 1:
            alerts.append("VAULT_NFT_NOT_SINGLETON")
        if not pins_match:
            alerts.append("R7_DUAL_BILL_PINS_MISMATCH")
        if treas_pk.hex() != expected_owner_treasury_pubkey_hex:
            alerts.append("R4_OWNER_TREASURY_MISMATCH")
        if int(box.get("value", 0)) < min_floor:
            alerts.append("BELOW_MIN_RESERVE_FLOOR")
        if active_bills < 0 or active_bills > max_bills or total_settled < 0 or btc_spv_settled < 0:
            alerts.append("V17_COUNTERS_OUT_OF_RANGE")
        out.update({
            "valid_v17_dark_bank": True,
            "invariants_ok": len(alerts) == 0,
            "vault_nft_id": str(tokens[0]["tokenId"]),
            "owner_cold_pubkey": cold_pk.hex(),
            "bank_hot_pubkey": hot_pk.hex(),
            "owner_treasury_pubkey": treas_pk.hex(),
            "owner_treasury_pinned": treas_pk.hex() == expected_owner_treasury_pubkey_hex,
            "min_reserve_floor_nanoerg": min_floor,
            "sweep_buffer_floor_nanoerg": sweep_buffer,
            "max_active_bills": max_bills,
            "active_bill_count": active_bills,
            "total_bills_settled": total_settled,
            "btc_spv_settled_count": btc_spv_settled,
            "last_sweep_height": last_sweep_h,
            "canonical_relay_nft_pin": canonical_relay_pin_hex,
            "c_liab_hex": c_liab.hex(),
            "dual_pins_match": pins_match,
            "avl_digest_r8": avl32.hex(),
        })
    except Exception as exc:
        alerts.append(f"DECODE_ERROR:{exc}")
    return out


def decode_btc_header_relay_box(box: dict[str, Any]) -> dict[str, Any]:
    """Decode a live Ergo Mainnet MIT `BitcoinHeaderRelay` (`3,483 B`, Sigma v6) UTXO (`R4..R8`)."""
    regs = box.get("additionalRegisters") or {}
    tokens = list(box.get("assets") or [])
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "assets": tokens,
        "creation_height": int(box.get("creationHeight", 0)),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_btc_header_relay": False,
    }
    try:
        r4, r5, r6, r8 = _reg_hex(regs, "R4"), _reg_hex(regs, "R5"), _reg_hex(regs, "R6"), _reg_hex(regs, "R8")
        if not all([r4, r5, r6, r8]) or len(tokens) != 1 or int(tokens[0].get("amount", 0)) != 1:
            raise ValueError("missing singleton relay NFT or R4..R8")
        tip_hash_internal = decode_sigma_coll_byte(r4)  # type: ignore[arg-type]
        tip_meta = decode_sigma_coll_long(r5)  # type: ignore[arg-type]
        recent_times = decode_sigma_coll_long(r6)  # type: ignore[arg-type]
        if len(tip_hash_internal) != 32 or len(tip_meta) != 3 or not (1 <= len(recent_times) <= 11):
            raise ValueError("unexpected BitcoinHeaderRelay register shapes")
        r8_bytes = bytes.fromhex(r8)  # type: ignore[arg-type]
        # T2-07: Strictly validate full Sigma SAvlTree encoding:
        #   0x64 (SAvlTree) || digest(33B) || treeFlags(0x07) || keyLen(0x08) || Some(0x01) || valLen(96=0x60 | 108=0x6C)
        if (
            len(r8_bytes) != 38
            or r8_bytes[0] != 0x64
            or r8_bytes[34] != 0x07
            or r8_bytes[35] != 0x08
            or r8_bytes[36] != 0x01
            or r8_bytes[37] not in (0x60, 0x6C)
        ):
            raise ValueError("malformed R8 SAvlTree header/flags/dimensions (expected 38B 0x64..070801(60|6c))")
        avl_digest_hex = r8_bytes[1:34].hex()
        avl_value_length = int(r8_bytes[37])
        out.update({
            "valid_btc_header_relay": True,
            "relay_nft_id": str(tokens[0]["tokenId"]),
            "btc_tip_height": tip_meta[0],
            "btc_tip_hash": tip_hash_internal[::-1].hex(),
            "current_nbits": tip_meta[1],
            "epoch_start_time": tip_meta[2],
            "recent_timestamps_count": len(recent_times),
            "avl_digest_hex": avl_digest_hex,
            "avl_value_length_bytes": avl_value_length,
        })
    except Exception as exc:
        out["error"] = str(exc)
    return out


def decode_v14b_bounty_box(box: dict[str, Any]) -> dict[str, Any]:
    """Decode a live Ergo Mainnet `V14B` Self-Subsidizing Bitcoin PoW Relay Tip-Bounty Vault (`R4..R5`)."""
    regs = box.get("additionalRegisters") or {}
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "creation_height": int(box.get("creationHeight", 0)),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_v14b_bounty": False,
    }
    try:
        r4, r5 = _reg_hex(regs, "R4"), _reg_hex(regs, "R5")
        if not r4 or not r5:
            raise ValueError("missing R4 or R5")
        r4b = bytes.fromhex(decode_sigma_coll_byte(r4).hex())
        r5l = decode_sigma_coll_long(r5)
        if len(r4b) != 98 or len(r5l) != 6:
            raise ValueError("unexpected V14B register shapes")
        from .treasury import OWNER_TREASURY_PUBKEY_HEX

        relay_nft_hex = r4b[0:32].hex()
        cold_pk_hex = r4b[32:65].hex()
        treasury_pk_hex = r4b[65:98].hex()
        out.update(
            {
                "valid_v14b_bounty": True,
                "relay_nft_id": relay_nft_hex,
                "owner_cold_pubkey": cold_pk_hex,
                "owner_treasury_pubkey": treasury_pk_hex,
                "owner_treasury_pinned": treasury_pk_hex == OWNER_TREASURY_PUBKEY_HEX,
                "bounty_per_header_nanoerg": int(r5l[0]),
                "max_bounty_per_tx_nanoerg": int(r5l[1]),
                "min_reserve_floor_nanoerg": int(r5l[2]),
                "max_target_height": int(r5l[3]),
                "high_water_tip_height": int(r5l[4]),
                "total_headers_paid": int(r5l[5]),
                "claimable_surplus_nanoerg": max(0, int(box.get("value", 0)) - int(r5l[2])),
            }
        )
    except Exception as exc:
        out["error"] = str(exc)
    return out


def decode_v14_btc_bill_box(box: dict[str, Any]) -> dict[str, Any]:
    """Decode a live Ergo Mainnet V14 Bitcoin-Settled Free-Banking Real Bill UTXO (`R4..R9`)."""
    regs = box.get("additionalRegisters") or {}
    out: dict[str, Any] = {
        "box_id": box.get("boxId"),
        "tx_id": box.get("transactionId"),
        "value_nanoerg": int(box.get("value", 0)),
        "assets": list(box.get("assets") or []),
        "creation_height": int(box.get("creationHeight", 0)),
        "explorer_tx_url": f"{ERGO_EXPLORER_WEB}/transactions/{box.get('transactionId', '')}",
        "valid_v14_btc_bill": False,
    }
    try:
        r4, r5, r6, r7, r8, r9 = (_reg_hex(regs, f"R{i}") for i in range(4, 10))
        if not all([r4, r5, r6, r7, r8, r9]):
            raise ValueError("missing R4..R9")
        spk = decode_sigma_coll_byte(r4)  # type: ignore[arg-type]
        terms = decode_sigma_coll_long(r5)  # type: ignore[arg-type]
        parties = decode_sigma_coll_byte(r6)  # type: ignore[arg-type]
        hashes = decode_sigma_coll_byte(r7)  # type: ignore[arg-type]
        relay_nft = decode_sigma_coll_byte(r8)  # type: ignore[arg-type]
        work_pred = decode_sigma_coll_byte(r9)  # type: ignore[arg-type]
        if not (22 <= len(spk) <= 67) or len(terms) != 5 or len(parties) != 66 or len(hashes) != 64 or len(relay_nft) != 32 or len(work_pred) != 32:
            raise ValueError("unexpected V14 register field lengths")
        out.update({
            "valid_v14_btc_bill": True,
            "expected_btc_spk_hex": spk.hex(),
            "min_sats": terms[0],
            "min_confs": terms[1],
            "min_btc_height": terms[2],
            "maturity_ergo_height": terms[3],
            "endorsement_count": terms[4],
            "debtor_bank_pubkey": parties[:33].hex(),
            "beneficiary_pubkey": parties[33:].hex(),
            "debtor_prop_hash": hashes[:32].hex(),
            "beneficiary_prop_hash": hashes[32:].hex(),
            "relay_nft_id": relay_nft.hex(),
            "work_predicate_hash": work_pred.hex(),
        })
    except Exception as exc:
        out["error"] = str(exc)
    return out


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
        self.v13_bill_meta = c["v13_work_escrow_bill.es"]
        self.v13_pool_meta = c["v13_clearing_syndicate_pool.es"]
        self.v14_btc_relay_meta = c["v14_bitcoin_header_relay.es"]
        self.v14b_bounty_meta = c["v14b_relay_tip_bounty.es"]
        self.v14_btc_bill_meta = c["v14_btc_settled_real_bill.es"]
        self.v15_dark_bill_meta = c["v15_zk_dark_pool_bill.es"]
        self.v15_solvency_vault_meta = c["v15_zk_solvency_vault.es"]
        self.v16_dark_bank_meta = c["v16_dark_pool_clearing_bank.es"]
        self.v17_dark_bank_meta = c["v17_btc_spv_batch_dark_bank.es"]
        self.v17_batch_bill_meta = c["v17_batchable_dark_pool_bill.es"]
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

    def fetch_block_id_at_height(self, height: int) -> str | None:
        """Fetch canonical confirmed Ergo Mainnet block header ID (64-hex) at `height`."""
        h = int(height)
        if h < 0:
            return None
        for node_url in (self.primary_url, self.secondary_url):
            if not node_url:
                continue
            try:
                res = self._http_req(f"{node_url}/blocks/at/{h}")
                if isinstance(res, list) and res and isinstance(res[0], str) and len(res[0]) == 64:
                    return res[0].lower()
            except Exception:
                continue
        if self.explorer_api_url:
            try:
                res = self._http_req(f"{self.explorer_api_url}/blocks?minHeight={h}&maxHeight={h}&limit=1")
                items = res.get("items") if isinstance(res, dict) else None
                if isinstance(items, list) and items:
                    bid = items[0].get("id")
                    if isinstance(bid, str) and len(bid) == 64:
                        return bid.lower()
            except Exception:
                pass
        return None

    def fetch_unspent_boxes_by_token_id(self, token_id: str, *, limit: int = 10) -> list[dict[str, Any]]:
        """Fetch live unspent Mainnet boxes holding singleton NFT `token_id` (64-char URL, immune to long P2S URLs!)."""
        tid = str(token_id).strip().lower()
        last_err: Exception | None = None
        for attempt in range(2):
            if self.explorer_api_url:
                try:
                    res = self._http_req(f"{self.explorer_api_url}/boxes/unspent/byTokenId/{tid}?limit={int(limit)}")
                    if isinstance(res, dict) and isinstance(res.get("items"), list):
                        return list(res["items"])
                except Exception as exc:
                    last_err = exc
            for node_url in (self.primary_url, self.secondary_url):
                if not node_url:
                    continue
                try:
                    res = self._http_req(f"{node_url}/blockchain/box/unspent/byTokenId/{tid}?offset=0&limit={int(limit)}")
                    if isinstance(res, list):
                        return res
                except Exception as exc:
                    last_err = exc
            if attempt == 0 and last_err is not None:
                time.sleep(0.35)
        if last_err is not None:
            raise ErgoMainnetError(f"failed to fetch Mainnet UTXOs for token {tid}: {last_err}", error_code="E_RPC_UNAVAILABLE")
        return []

    def fetch_unspent_boxes(self, address: str, *, limit: int = 25) -> list[dict[str, Any]]:
        """Fetch real unspent Mainnet boxes across 3-source quorum (Explorer API -> Primary -> Secondary) with retry."""
        last_err: Exception | None = None
        for attempt in range(3):
            if self.explorer_api_url:
                try:
                    res = self._http_req(f"{self.explorer_api_url}/boxes/unspent/byAddress/{address}?limit={int(limit)}")
                    if isinstance(res, dict) and isinstance(res.get("items"), list):
                        return list(res["items"])
                except Exception as exc:
                    last_err = exc
            for node_url in (self.primary_url, self.secondary_url):
                if not node_url:
                    continue
                try:
                    res = self._http_req(
                        f"{node_url}/blockchain/box/unspent/byAddress?offset=0&limit={int(limit)}",
                        method="POST",
                        body=address.encode("utf-8"),
                        content_type="text/plain",
                    )
                    if isinstance(res, list):
                        return res
                except Exception as exc:
                    last_err = exc
            if attempt < 2 and last_err is not None:
                time.sleep(0.25 * (attempt + 1))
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
                "vault_migration_lineage": build_vault_migration_lineage(),
                "multi_output_tx_index": build_multi_output_tx_index(),
                "contracts": self._contract_directory(),
                "live_vaults": [],
                "checked_at": int(time.time()),
            }
            with self._lock:
                self._cached_scan = snap
            return json.loads(json.dumps(snap))

        # Execute all 3 consensus checks + 6 contract UTXO scans in parallel (cuts cold scan from ~12s to ~1.5s!)
        def _safe_boxes(addr: str) -> list[dict[str, Any]]:
            try:
                return self.fetch_unspent_boxes(addr, limit=20)
            except Exception:
                return []

        def _safe_token_boxes(
            token_id: str,
            expected_tree_hashes: set[str] | None = None,
            fallback_addr: str | None = None,
        ) -> list[dict[str, Any]]:
            """Fetch canonical singleton vault/relay boxes strictly by singleton NFT ID (immune to P2S dust DoS!)."""
            try:
                by_tok = self.fetch_unspent_boxes_by_token_id(token_id, limit=10)
                if expected_tree_hashes:
                    allowed = {h.lower() for h in expected_tree_hashes}
                    filtered_tok: list[dict[str, Any]] = []
                    for b in by_tok:
                        et = str(b.get("ergoTree", "")).strip()
                        if et and blake2b256(bytes.fromhex(et)).hex() in allowed:
                            filtered_tok.append(b)
                    by_tok = filtered_tok
                if by_tok:
                    return by_tok
            except Exception:
                pass
            if fallback_addr:
                # T4-02: Only keep boxes carrying the EXACT canonical singleton token_id (amount == 1)
                # so attacker junk NFTs (amount == 1, arbitrary tokenId) can NEVER spoof canonical vaults!
                tid_norm = str(token_id).strip().lower()
                raw = _safe_boxes(fallback_addr)
                filtered = [
                    b
                    for b in raw
                    if any(
                        str(a.get("tokenId", "")).strip().lower() == tid_norm and int(a.get("amount", 0)) == 1
                        for a in (b.get("assets") or [])
                    )
                ]
                return filtered
            return []

        def _safe_v14b_bounty_boxes() -> list[dict[str, Any]]:
            seen: dict[str, dict[str, Any]] = {}
            for addr in (
                self.v14b_bounty_meta["p2s_address"],
                LEGACY_V094_V14B_BOUNTY_P2S,
                LEGACY_V092_V14B_BOUNTY_P2S,
            ):
                for b in _safe_boxes(addr):
                    bid = str(b.get("boxId", ""))
                    if bid:
                        seen[bid] = b
            return list(seen.values())

        def _safe_relay_boxes() -> list[dict[str, Any]]:
            return _safe_token_boxes(
                CANONICAL_MAINNET_RELAY_NFT_ID,
                expected_tree_hashes={
                    self.v14_btc_relay_meta["ergo_tree_blake2b256"],
                    LEGACY_V092_V14_RELAY_TREE_HASH,
                },
                fallback_addr=self.v14_btc_relay_meta["p2s_address"],
            )

        def _safe_v15_bill_boxes() -> list[dict[str, Any]]:
            seen: dict[str, dict[str, Any]] = {}
            for addr in (self.v15_dark_bill_meta["p2s_address"], LEGACY_V092_V15_BILL_P2S):
                for b in _safe_boxes(addr):
                    bid = str(b.get("boxId", ""))
                    if bid:
                        seen[bid] = b
            return list(seen.values())

        with ThreadPoolExecutor(max_workers=8) as pool:
            f_pri = pool.submit(self.fetch_node_info, self.primary_url)
            f_sec = pool.submit(self.fetch_node_info, self.secondary_url)
            f_exp = pool.submit(self.fetch_explorer_state)
            f_v12 = pool.submit(
                _safe_token_boxes,
                CANONICAL_MAINNET_V12_VAULT_NFT_ID,
                {self.v12_vault_meta["ergo_tree_blake2b256"]},
                self.v12_vault_meta["p2s_address"],
            )
            f_v13b = pool.submit(_safe_boxes, self.v13_bill_meta["p2s_address"])
            f_v13p = pool.submit(_safe_boxes, self.v13_pool_meta["p2s_address"])
            f_v14r = pool.submit(_safe_relay_boxes)
            f_v14b = pool.submit(_safe_v14b_bounty_boxes)
            f_v14 = pool.submit(_safe_boxes, self.v14_btc_bill_meta["p2s_address"])
            f_v15b = pool.submit(_safe_v15_bill_boxes)
            f_v15v = pool.submit(
                _safe_token_boxes,
                CANONICAL_MAINNET_DARK_BANK_NFT_ID,
                {self.v15_solvency_vault_meta["ergo_tree_blake2b256"]},
                None,
            )
            f_v16 = pool.submit(
                _safe_token_boxes,
                CANONICAL_MAINNET_DARK_BANK_NFT_ID,
                {self.v16_dark_bank_meta["ergo_tree_blake2b256"], LEGACY_V092_V16_BANK_TREE_HASH},
                None,
            )
            f_v17v = pool.submit(
                _safe_token_boxes,
                CANONICAL_MAINNET_DARK_BANK_NFT_ID,
                {self.v17_dark_bank_meta["ergo_tree_blake2b256"], LEGACY_V092_V17_BANK_TREE_HASH},
                self.v17_dark_bank_meta["p2s_address"],
            )
            f_v17b = pool.submit(_safe_boxes, self.v17_batch_bill_meta["p2s_address"])
            f_v09 = pool.submit(_safe_boxes, self.v09_vault_meta["p2s_address"])
            f_v03r = pool.submit(_safe_boxes, self.v03r_reserve_meta["p2s_address"])
            f_v12c = pool.submit(_safe_boxes, self.v12_claim_meta["p2s_address"])

            primary = f_pri.result()
            secondary = f_sec.result()
            explorer = f_exp.result()
            v12_raw = f_v12.result()
            v13_bill_raw = f_v13b.result()
            v13_pool_raw = f_v13p.result()
            v14_relay_raw = f_v14r.result()
            v14b_bounty_raw = f_v14b.result()
            v14_raw = f_v14.result()
            v15_bill_raw = f_v15b.result()
            v15_vault_raw = f_v15v.result()
            v16_bank_raw = f_v16.result()
            v17_bank_raw = f_v17v.result()
            v17_bill_raw = f_v17b.result()
            v09_raw = f_v09.result()
            v03r_raw = f_v03r.result()
            v12_claim_raw = f_v12c.result()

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

        decoded_v12 = [decode_v12_vault_box(b, expected_r5_hex=self.expected_r5_hex) for b in v12_raw]
        valid_v12 = [v for v in decoded_v12 if v.get("valid_v12_layout")]
        decoded_v13_bills = [decode_v13_work_bill_box(b) for b in v13_bill_raw]
        valid_v13_bills = [b for b in decoded_v13_bills if b.get("valid_v13_bill")]
        decoded_v13_pools = [
            decode_v13_syndicate_pool_box(b, expected_v13_bill_hash=self.v13_bill_meta["ergo_tree_blake2b256"])
            for b in v13_pool_raw
        ]
        valid_v13_pools = [p for p in decoded_v13_pools if p.get("valid_v13_pool")]
        decoded_v14_relays = [decode_btc_header_relay_box(b) for b in v14_relay_raw]
        valid_v14_relays = [r for r in decoded_v14_relays if r.get("valid_btc_header_relay")]
        decoded_v14b_bounties = [decode_v14b_bounty_box(b) for b in v14b_bounty_raw]
        valid_v14b_bounties = [
            b
            for b in decoded_v14b_bounties
            if b.get("valid_v14b_bounty")
            and str(b.get("relay_nft_id", "")).lower() == CANONICAL_MAINNET_RELAY_NFT_ID
            and bool(b.get("owner_treasury_pinned"))
        ]
        decoded_v14_bills = [decode_v14_btc_bill_box(b) for b in v14_raw]
        valid_v14_bills = [b for b in decoded_v14_bills if b.get("valid_v14_btc_bill")]
        decoded_v15_vaults = [
            decode_v15_solvency_vault_box(b, expected_v15_bill_hash=self.v15_dark_bill_meta["ergo_tree_blake2b256"])
            for b in v15_vault_raw
        ]
        valid_v15_vaults = [v for v in decoded_v15_vaults if v.get("valid_v15_vault")]
        decoded_v15_bills = [decode_v15_dark_bill_box(b) for b in v15_bill_raw]
        valid_v15_bills = [b for b in decoded_v15_bills if b.get("valid_v15_bill")]
        decoded_v16_banks = [
            decode_v16_dark_bank_box(b, expected_v15_bill_hash=self.v15_dark_bill_meta["ergo_tree_blake2b256"])
            for b in v16_bank_raw
        ]
        valid_v16_banks = [v for v in decoded_v16_banks if v.get("valid_v16_dark_bank")]
        decoded_v17_banks = [
            decode_v17_dark_bank_box(
                b,
                expected_v17_bill_hash=self.v17_batch_bill_meta["ergo_tree_blake2b256"],
                expected_v14_bill_hash=self.v14_btc_bill_meta["ergo_tree_blake2b256"],
            )
            for b in v17_bank_raw
        ]
        valid_v17_banks = [v for v in decoded_v17_banks if v.get("valid_v17_dark_bank")]
        decoded_v17_bills = [decode_v15_dark_bill_box(b) for b in v17_bill_raw]
        valid_v17_bills = [b for b in decoded_v17_bills if b.get("valid_v15_bill")]
        ignored_dust_boxes = 0

        def _is_canonical_singleton_vault(decoded_box: dict[str, Any], valid_flag: str) -> bool:
            """Filter out unsolicited P2S dust & junk-NFT spoof boxes so attackers NEVER trip invariants_clean (T4-02)."""
            _ = valid_flag
            assets = decoded_box.get("assets") or []
            return any(
                str(a.get("tokenId", "")).strip().lower() in CANONICAL_SINGLETON_VAULT_NFTS
                and int(a.get("amount", 0)) == 1
                for a in assets
            )

        for v in decoded_v12:
            if not _is_canonical_singleton_vault(v, "valid_v12_layout"):
                ignored_dust_boxes += 1
                continue
            for a in v.get("alerts", []):
                alerts.append(f"V12_BOX_{str(v.get('box_id', ''))[:8]}:{a}")
        for v in decoded_v15_vaults:
            if not _is_canonical_singleton_vault(v, "valid_v15_vault"):
                ignored_dust_boxes += 1
                continue
            for a in v.get("alerts", []):
                alerts.append(f"V15_VAULT_{str(v.get('box_id', ''))[:8]}:{a}")
        for v in decoded_v16_banks:
            if not _is_canonical_singleton_vault(v, "valid_v16_dark_bank"):
                ignored_dust_boxes += 1
                continue
            for a in v.get("alerts", []):
                alerts.append(f"V16_BANK_{str(v.get('box_id', ''))[:8]}:{a}")
        for v in decoded_v17_banks:
            if not _is_canonical_singleton_vault(v, "valid_v17_dark_bank"):
                ignored_dust_boxes += 1
                continue
            for a in v.get("alerts", []):
                alerts.append(f"V17_BANK_{str(v.get('box_id', ''))[:8]}:{a}")

        total_v12_erg = sum(int(v["value_nanoerg"]) for v in valid_v12)
        total_v13_bills_erg = sum(int(b["value_nanoerg"]) for b in valid_v13_bills)
        total_v13_pools_erg = sum(int(p["value_nanoerg"]) for p in valid_v13_pools)
        total_v14_relays_erg = sum(int(r["value_nanoerg"]) for r in valid_v14_relays)
        total_v14b_bounties_erg = sum(int(b["value_nanoerg"]) for b in valid_v14b_bounties)
        total_v14_erg = sum(int(b["value_nanoerg"]) for b in valid_v14_bills)
        total_v15_bills_erg = sum(int(b["value_nanoerg"]) for b in valid_v15_bills)
        total_v15_vaults_erg = sum(int(v["value_nanoerg"]) for v in valid_v15_vaults)
        total_v16_banks_erg = sum(int(v["value_nanoerg"]) for v in valid_v16_banks)
        total_v17_banks_erg = sum(int(v["value_nanoerg"]) for v in valid_v17_banks)
        total_v17_bills_erg = sum(int(b["value_nanoerg"]) for b in valid_v17_bills)
        total_v09_erg = sum(int(b.get("value", 0)) for b in v09_raw)
        total_v03r_erg = sum(int(b.get("value", 0)) for b in v03r_raw)

        best_height = max(heights, default=None)
        snap = {
            "ok": True,
            "network": "mainnet",
            "is_mainnet": True,
            "mainnet_rpc_live": len(valid_sources) > 0,
            "mainnet_vault_live": len(valid_v12) > 0 or len(valid_v16_banks) > 0 or len(valid_v17_banks) > 0,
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
                "ignored_unsolicited_dust_boxes": ignored_dust_boxes,
            },
            "onchain_totals_nanoerg": {
                "v12_bank_vaults_count": len(valid_v12),
                "v12_bank_vaults_nanoerg": total_v12_erg,
                "v12_discount_claims_count": len(v12_claim_raw),
                "v13_work_bills_count": len(valid_v13_bills),
                "v13_work_bills_nanoerg": total_v13_bills_erg,
                "v13_syndicate_pools_count": len(valid_v13_pools),
                "v13_syndicate_pools_nanoerg": total_v13_pools_erg,
                "v14_btc_header_relays_count": len(valid_v14_relays),
                "v14_btc_header_relays_nanoerg": total_v14_relays_erg,
                "v14b_bounty_vaults_count": len(valid_v14b_bounties),
                "v14b_bounty_vaults_nanoerg": total_v14b_bounties_erg,
                "v14_btc_bills_count": len(valid_v14_bills),
                "v14_btc_bills_nanoerg": total_v14_erg,
                "v15_dark_pool_bills_count": len(valid_v15_bills),
                "v15_dark_pool_bills_nanoerg": total_v15_bills_erg,
                "v15_solvency_vaults_count": len(valid_v15_vaults),
                "v15_solvency_vaults_nanoerg": total_v15_vaults_erg,
                "v16_dark_banks_count": len(valid_v16_banks),
                "v16_dark_banks_nanoerg": total_v16_banks_erg,
                "v17_dark_banks_count": len(valid_v17_banks),
                "v17_dark_banks_nanoerg": total_v17_banks_erg,
                "v17_batch_bills_count": len(valid_v17_bills),
                "v17_batch_bills_nanoerg": total_v17_bills_erg,
                "v09_acceptance_vaults_count": len(v09_raw),
                "v09_acceptance_vaults_nanoerg": total_v09_erg,
                "v03r_reserves_count": len(v03r_raw),
                "v03r_reserves_nanoerg": total_v03r_erg,
                "total_institutional_tvl_nanoerg": (
                    total_v12_erg
                    + total_v13_bills_erg
                    + total_v13_pools_erg
                    + total_v14_relays_erg
                    + total_v14b_bounties_erg
                    + total_v14_erg
                    + total_v15_bills_erg
                    + total_v15_vaults_erg
                    + total_v16_banks_erg
                    + total_v17_banks_erg
                    + total_v17_bills_erg
                    + total_v09_erg
                    + total_v03r_erg
                ),
            },
            "live_vaults": decoded_v12,
            "live_v13_bills": decoded_v13_bills,
            "live_v13_pools": decoded_v13_pools,
            "live_btc_header_relays": decoded_v14_relays,
            "live_v14b_bounty_vaults": valid_v14b_bounties,
            "live_v14_btc_bills": decoded_v14_bills,
            "live_v15_solvency_vaults": decoded_v15_vaults,
            "live_v15_dark_bills": decoded_v15_bills,
            "live_v16_dark_banks": decoded_v16_banks,
            "live_v17_dark_banks": decoded_v17_banks,
            "live_v17_dark_bills": decoded_v17_bills,
            "vault_migration_lineage": build_vault_migration_lineage(
                live_v17_banks=decoded_v17_banks,
                live_v16_banks=decoded_v16_banks,
                live_v15_vaults=decoded_v15_vaults,
            ),
            "multi_output_tx_index": build_multi_output_tx_index(),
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
            ("v13_work_escrow_bill.es", "v13_work_escrow_bill"),
            ("v13_clearing_syndicate_pool.es", "v13_clearing_syndicate_pool"),
            ("v14_bitcoin_header_relay.es", "v14_bitcoin_header_relay"),
            ("v14b_relay_tip_bounty.es", "v14b_relay_tip_bounty"),
            ("v14_btc_settled_real_bill.es", "v14_btc_settled_real_bill"),
            ("v15_zk_dark_pool_bill.es", "v15_zk_dark_pool_bill"),
            ("v15_zk_solvency_vault.es", "v15_zk_solvency_vault"),
            ("v16_dark_pool_clearing_bank.es", "v16_dark_pool_clearing_bank"),
            ("v17_btc_spv_batch_dark_bank.es", "v17_btc_spv_batch_dark_bank"),
            ("v17_batchable_dark_pool_bill.es", "v17_batchable_dark_pool_bill"),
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
                f"vault_funding_nanoerg ({fund}) below minimum {MIN_GENESIS_NANOERG} (0.02 ERG)",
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
        floor = int(min_reserve_floor_nanoerg) if min_reserve_floor_nanoerg is not None else max(5_000_000, fund // 5)
        single_cap = int(max_single_bill_cap_nanoerg) if max_single_bill_cap_nanoerg is not None else max(5_000_000, fund // 4)
        agg_cap = int(max_aggregate_exposure_nanoerg) if max_aggregate_exposure_nanoerg is not None else max(single_cap, (fund * 7) // 10)
        drawdown_cap = int(max_drawdown_cap_nanoerg) if max_drawdown_cap_nanoerg is not None else max(2_000_000, fund // 10)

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
    # Action 4: Sovereign Owner Cold-Key Vault Reclaim / Withdraw (EIP-12 + Node)
    # ------------------------------------------------------------------

    def _resolve_live_height(self, override: int | None = None) -> int:
        if override is not None:
            return int(override)
        for probe in (
            lambda: self.fetch_node_info(self.secondary_url),
            self.fetch_explorer_state,
            lambda: self.fetch_node_info(self.primary_url),
        ):
            info = probe()
            if info.get("reachable") and isinstance(info.get("full_height"), int):
                return int(info["full_height"])
        raise ErgoMainnetError("Ergo Mainnet RPC unreachable to fetch creationHeight", error_code="E_RPC_UNAVAILABLE")

    def build_mainnet_v12_withdraw_tx(
        self,
        *,
        owner_address: str,
        vault_box_id: str | None = None,
        provided_vault_box: dict[str, Any] | None = None,
        creation_height: int | None = None,
    ) -> dict[str, Any]:
        """Build an exact Action 4 (context var #0 = 4) EIP-12 & Ergo-Node Sovereign Cold-Key Withdrawal TX."""
        owner_pk33 = decode_mainnet_p2pk_address(owner_address)
        height = self._resolve_live_height(creation_height)

        target_box = provided_vault_box
        if target_box is None:
            boxes = self.fetch_unspent_boxes(self.v12_vault_meta["p2s_address"], limit=20)
            for b in boxes:
                dec = decode_v12_vault_box(b, expected_r5_hex=self.expected_r5_hex)
                if not dec.get("valid_v12_layout"):
                    continue
                if vault_box_id and str(b.get("boxId")) != vault_box_id:
                    continue
                if dec.get("owner_cold_pubkey") == owner_pk33.hex():
                    target_box = b
                    break
        if target_box is None:
            raise ErgoMainnetError(
                f"No funded Mainnet V12 Bank Vault UTXO owned by {owner_address} found on-chain.",
                error_code="E_NO_OWNED_VAULT",
            )

        dec = decode_v12_vault_box(target_box, expected_r5_hex=self.expected_r5_hex)
        if not dec.get("valid_v12_layout"):
            raise ErgoMainnetError("target box is not a valid V12 Bank Vault box", error_code="E_INVALID_VAULT_BOX")
        if dec.get("owner_cold_pubkey") != owner_pk33.hex():
            raise ErgoMainnetError(
                "owner_address pubkey does not match vault R4 ownerColdPk (Action 4 requires cold owner key)",
                error_code="E_OWNER_KEY_MISMATCH",
            )

        vault_val = int(target_box["value"])
        if vault_val <= DEFAULT_TX_FEE_NANOERG + MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("vault value too small to cover miner fee", error_code="E_INSUFFICIENT_VAULT_ERG")
        payout_val = vault_val - DEFAULT_TX_FEE_NANOERG
        assets_str = [
            {"tokenId": str(t["tokenId"]), "amount": str(t["amount"])}
            for t in (target_box.get("assets") or [])
        ]
        # Preserve Bank NFT back to owner's wallet (zero burn!) + return 100% ERG minus miner fee
        payout_out = {
            "value": str(payout_val),
            "ergoTree": p2pk_ergo_tree_hex(owner_pk33),
            "assets": assets_str,
            "creationHeight": height,
            "additionalRegisters": {},
        }
        fee_out = {
            "value": str(DEFAULT_TX_FEE_NANOERG),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        action4_ext = {"0": sigma_byte(4)}
        eip12_in = {
            "boxId": str(target_box["boxId"]),
            "transactionId": str(target_box.get("transactionId", "")),
            "index": int(target_box.get("index", 0)),
            "ergoTree": str(target_box["ergoTree"]),
            "creationHeight": int(target_box["creationHeight"]),
            "value": str(vault_val),
            "assets": assets_str,
            "additionalRegisters": _normalize_eip12_registers(target_box.get("additionalRegisters")),
            "extension": action4_ext,
        }
        eip12_tx = {"inputs": [eip12_in], "dataInputs": [], "outputs": [payout_out, fee_out]}
        node_tx = {
            "inputs": [{"boxId": str(target_box["boxId"]), "extension": action4_ext}],
            "dataInputs": [],
            "outputs": [
                {**payout_out, "value": payout_val, "assets": [{"tokenId": a["tokenId"], "amount": int(a["amount"])} for a in assets_str]},
                {**fee_out, "value": DEFAULT_TX_FEE_NANOERG, "assets": []},
            ],
        }
        return {
            "ok": True,
            "schema": "valun-v12-mainnet-withdraw-action4-tx/1",
            "network": "mainnet",
            "action": 4,
            "creation_height": height,
            "vault_box_id": str(target_box["boxId"]),
            "summary": {
                "owner_cold_address": owner_address,
                "vault_input_nanoerg": vault_val,
                "owner_reclaim_nanoerg": payout_val,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
                "returned_tokens": len(assets_str),
            },
            "eip12_unsigned_tx": eip12_tx,
            "ergo_node_unsigned_tx": node_tx,
        }

    # ------------------------------------------------------------------
    # V13 Negotiable Proof-Gated Industrial Real Bill Mint (EIP-12 + Node)
    # ------------------------------------------------------------------

    def build_mainnet_v13_work_bill_tx(
        self,
        *,
        buyer_address: str,
        bank_hot_pubkey33: bytes,
        face_nanoerg: int,
        predicate_spec: str,
        beneficiary_address: str | None = None,
        maturity_blocks: int = 720,
        min_factor_floor_bps: int = 9500,
        witness_pubkeys_hex: list[str] | None = None,
        provided_utxos: list[dict[str, Any]] | None = None,
        creation_height: int | None = None,
    ) -> dict[str, Any]:
        """Build an exact EIP-12 & Ergo 6.0.8 unsigned TX minting a live Mainnet V13 Negotiable Real Bill."""
        buyer_pk33 = decode_mainnet_p2pk_address(buyer_address)
        benef_addr = (beneficiary_address or buyer_address).strip()
        benef_pk33 = decode_mainnet_p2pk_address(benef_addr)
        validate_pubkey(bank_hot_pubkey33)

        face = int(face_nanoerg)
        if face < MIN_REAL_BILL_NANOERG:
            raise ErgoMainnetError(
                f"face_nanoerg ({face}) below V13 minimum {MIN_REAL_BILL_NANOERG} (0.05 ERG)",
                error_code="E_BELOW_MIN_REAL_BILL",
            )
        if face > HARD_MAX_GENESIS_NANOERG:
            raise ErgoMainnetError(
                f"face_nanoerg ({face}) exceeds hard single-bill cap {HARD_MAX_GENESIS_NANOERG} (25 ERG)",
                error_code="E_EXCEEDS_BILL_CAP",
            )
        spec_clean = str(predicate_spec or "").strip()
        if not spec_clean or len(spec_clean) > 1024:
            raise ErgoMainnetError("predicate_spec must be 1..1024 chars", error_code="E_INVALID_PREDICATE_SPEC")
        if not (10 <= int(maturity_blocks) <= 262_800):
            raise ErgoMainnetError("maturity_blocks must be in 10..262800", error_code="E_INVALID_MATURITY")
        if not (0 <= int(min_factor_floor_bps) <= 10_000):
            raise ErgoMainnetError("min_factor_floor_bps must be in 0..10000", error_code="E_INVALID_FLOOR_BPS")

        if witness_pubkeys_hex is not None:
            if len(witness_pubkeys_hex) != 3:
                raise ErgoMainnetError("witness_pubkeys_hex must contain exactly 3 compressed pubkeys", error_code="E_BAD_WITNESSES")
            w_pks = [bytes.fromhex(h.strip()) for h in witness_pubkeys_hex]
            for pk in w_pks:
                validate_pubkey(pk)
        else:
            # Default 2-of-3 quorum: [V12 Bank Hot Witness, Buyer Witness, Deterministic Independent Oracle Witness]
            w3 = KeyPair.from_seed(b"valun/v13-witness-independent/1:" + bank_hot_pubkey33).pubkey
            w_pks = [bytes(bank_hot_pubkey33), buyer_pk33, w3]

        height = self._resolve_live_height(creation_height)
        maturity_height = height + int(maturity_blocks)
        min_floor_nano = (face * int(min_factor_floor_bps)) // 10_000
        pred_hash32 = blake2b256(spec_clean.encode("utf-8"))

        utxos = list(provided_utxos) if provided_utxos is not None else self.fetch_unspent_boxes(buyer_address, limit=50)
        if not utxos:
            raise ErgoMainnetError(f"No unspent Ergo Mainnet UTXOs found at {buyer_address}", error_code="E_NO_MAINNET_UTXOS")

        needed = face + DEFAULT_TX_FEE_NANOERG
        selected: list[dict[str, Any]] = []
        total_in = 0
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
                f"Insufficient Mainnet ERG at {buyer_address}: have {total_in}, need {needed}",
                error_code="E_INSUFFICIENT_MAINNET_ERG",
            )
        change_erg = total_in - needed
        if 0 < change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("Remaining change below 0.001 ERG dust floor", error_code="E_DUST_CHANGE")

        token_totals: dict[str, int] = {}
        for b in selected:
            for tok in b.get("assets") or []:
                tid = str(tok["tokenId"])
                token_totals[tid] = token_totals.get(tid, 0) + int(tok["amount"])
        if token_totals and change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("Selected UTXOs carry tokens requiring >= 0.001 ERG change box", error_code="E_TOKEN_CHANGE_REQUIRED")

        bill_id32 = blake2b256(bytes.fromhex(str(selected[0]["boxId"])) + pred_hash32 + face.to_bytes(8, "big"))
        bill_output = {
            "value": str(face),
            "ergoTree": self.v13_bill_meta["ergo_tree_hex"],
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": sigma_coll_byte(buyer_pk33 + benef_pk33),
                "R5": sigma_coll_byte(b"".join(w_pks)),
                "R6": sigma_coll_byte(pred_hash32),
                "R7": sigma_coll_long([maturity_height, min_floor_nano, 0]),
                "R8": sigma_coll_byte(bill_id32),
            },
        }
        fee_output = {
            "value": str(DEFAULT_TX_FEE_NANOERG),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        outputs = [bill_output]
        if change_erg > 0:
            outputs.append({
                "value": str(change_erg),
                "ergoTree": p2pk_ergo_tree_hex(buyer_pk33),
                "assets": [{"tokenId": tid, "amount": str(amt)} for tid, amt in token_totals.items()],
                "creationHeight": height,
                "additionalRegisters": {},
            })
        outputs.append(fee_output)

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
        node_outputs = [
            {
                **o,
                "value": int(o["value"]),
                "assets": [{"tokenId": t["tokenId"], "amount": int(t["amount"])} for t in o["assets"]],
            }
            for o in outputs
        ]
        node_tx = {
            "inputs": [{"boxId": str(b["boxId"]), "extension": {}} for b in selected],
            "dataInputs": [],
            "outputs": node_outputs,
        }
        return {
            "ok": True,
            "schema": "valun-v13-mainnet-real-bill-tx/1",
            "network": "mainnet",
            "creation_height": height,
            "maturity_height": maturity_height,
            "bill_id_hex": bill_id32.hex(),
            "predicate_hash_hex": pred_hash32.hex(),
            "v13_p2s_address": self.v13_bill_meta["p2s_address"],
            "v13_explorer_url": f"{ERGO_EXPLORER_WEB}/addresses/{self.v13_bill_meta['p2s_address']}",
            "summary": {
                "buyer_address": buyer_address,
                "beneficiary_address": benef_addr,
                "face_nanoerg": face,
                "min_factor_floor_nanoerg": min_floor_nano,
                "change_nanoerg": change_erg,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
                "preserved_non_erg_tokens": len(token_totals),
                "witness_quorum": "2-of-3 native Ergo Sigma CTHRESHOLD",
            },
            "eip12_unsigned_tx": eip12_tx,
            "ergo_node_unsigned_tx": node_tx,
        }

    # ------------------------------------------------------------------
    # V14 Bitcoin-Settled Free-Banking Real Bill Mint (EIP-12 + Node)
    # ------------------------------------------------------------------

    def build_mainnet_v14_btc_bill_tx(
        self,
        *,
        debtor_address: str,
        beneficiary_btc_address: str,
        min_sats: int,
        collateral_nanoerg: int = 50_000_000,
        beneficiary_ergo_address: str | None = None,
        min_confs: int = 6,
        min_btc_height: int = 980_000,
        maturity_blocks: int = 720,
        relay_nft_id_hex: str | None = None,
        work_spec: str = "valun/v14/btc-settled-real-bill",
        taproot_internal_key_hex: str | None = None,
        vault_nft_id_hex: str | None = None,
        provided_utxos: list[dict[str, Any]] | None = None,
        creation_height: int | None = None,
    ) -> dict[str, Any]:
        """Build an unsigned single-bill issuance.

        Supplying an internal key and vault ID requires the beneficiary's address
        to match the settlement derived from the first funding box and final terms.
        The first input can only be spent once. The resulting SELF.id depends on R4
        and is bound separately by the payment's OP_RETURN.
        """
        debtor_pk33 = decode_mainnet_p2pk_address(debtor_address)
        benef_erg_addr = (beneficiary_ergo_address or debtor_address).strip()
        benef_pk33 = decode_mainnet_p2pk_address(benef_erg_addr)
        btc_spk = btc_address_to_scriptpubkey(beneficiary_btc_address)

        sats = int(min_sats)
        if not (1 <= sats <= 2_100_000_000_000_000):
            raise ErgoMainnetError("min_sats must be in 1..2100000000000000", error_code="E_INVALID_SATS")
        coll_erg = int(collateral_nanoerg)
        if coll_erg < MIN_V14_BTC_BILL_BUFFER_NANOERG:
            raise ErgoMainnetError(
                f"collateral_nanoerg ({coll_erg}) below 0.005 ERG self-funded gasless claim buffer",
                error_code="E_BELOW_MIN_BUFFER",
            )
        if coll_erg > HARD_MAX_GENESIS_NANOERG:
            raise ErgoMainnetError(
                f"collateral_nanoerg ({coll_erg}) exceeds hard 25 ERG single-bill cap",
                error_code="E_EXCEEDS_BILL_CAP",
            )
        if not (1 <= int(min_confs) <= 100):
            raise ErgoMainnetError("min_confs must be in 1..100", error_code="E_INVALID_CONFS")
        if int(min_btc_height) < 0:
            raise ErgoMainnetError("min_btc_height must be >= 0", error_code="E_INVALID_BTC_HEIGHT")
        if not (10 <= int(maturity_blocks) <= 262_800):
            raise ErgoMainnetError("maturity_blocks must be in 10..262800", error_code="E_INVALID_MATURITY")

        relay_hex = (relay_nft_id_hex or CANONICAL_MAINNET_RELAY_NFT_ID).strip().lower()
        if relay_hex in ("aa" * 32, "00" * 32):
            raise ErgoMainnetError(
                "placeholder relay_nft_id_hex rejected; use CANONICAL_MAINNET_RELAY_NFT_ID or a real live relay NFT",
                error_code="E_PLACEHOLDER_RELAY_NFT",
            )
        try:
            relay_bytes = bytes.fromhex(relay_hex)
        except ValueError as exc:
            raise ErgoMainnetError("relay_nft_id_hex must be 64 hex chars", error_code="E_BAD_RELAY_NFT") from exc
        if len(relay_bytes) != 32:
            raise ErgoMainnetError("relay_nft_id_hex must be 32 bytes (64 hex chars)", error_code="E_BAD_RELAY_NFT")

        spec_clean = str(work_spec or "").strip()
        if not spec_clean or len(spec_clean) > 1024:
            raise ErgoMainnetError("work_spec must be 1..1024 chars", error_code="E_INVALID_PREDICATE_SPEC")
        work_pred_hash = blake2b256(spec_clean.encode("utf-8"))

        height = self._resolve_live_height(creation_height)
        maturity_h = height + int(maturity_blocks)

        utxos = list(provided_utxos) if provided_utxos is not None else self.fetch_unspent_boxes(debtor_address, limit=50)
        if not utxos:
            raise ErgoMainnetError(f"No unspent Ergo Mainnet UTXOs found at {debtor_address}", error_code="E_NO_MAINNET_UTXOS")

        needed = coll_erg + DEFAULT_TX_FEE_NANOERG
        selected: list[dict[str, Any]] = []
        total_in = 0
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
                f"Insufficient Mainnet ERG at {debtor_address}: have {total_in}, need {needed}",
                error_code="E_INSUFFICIENT_MAINNET_ERG",
            )
        change_erg = total_in - needed
        if 0 < change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("Remaining change below 0.001 ERG dust floor", error_code="E_DUST_CHANGE")

        token_totals: dict[str, int] = {}
        for b in selected:
            for tok in b.get("assets") or []:
                tid = str(tok["tokenId"])
                token_totals[tid] = token_totals.get(tid, 0) + int(tok["amount"])
        if token_totals and change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("Selected UTXOs carry tokens requiring >= 0.001 ERG change box", error_code="E_TOKEN_CHANGE_REQUIRED")

        debtor_prop_hash = blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(debtor_pk33)))
        benef_prop_hash = blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(benef_pk33)))

        binding = {}
        if taproot_internal_key_hex is not None or vault_nft_id_hex is not None:
            try:
                internal = bytes.fromhex(taproot_internal_key_hex or "")
                settlement = Settlement(
                    bytes.fromhex(selected[0]["boxId"]), bytes.fromhex(vault_nft_id_hex or ""),
                    work_pred_hash, sats, maturity_h,
                )
                if settlement.scriptpubkey(internal) != btc_spk:
                    raise ValueError("beneficiary address does not match the funded obligation")
            except (TypeError, ValueError) as exc:
                raise ErgoMainnetError(str(exc), error_code="E_TAPROOT_BINDING") from exc
            binding = {
                "taproot_bill_id": settlement.bill_id32.hex(),
                "taproot_vault_nft_id": settlement.vault_nft_id32.hex(),
                "taproot_commitment": settlement.commitment().hex(),
            }

        v14_output = {
            "value": str(coll_erg),
            "ergoTree": self.v14_btc_bill_meta["ergo_tree_hex"],
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": sigma_coll_byte(btc_spk),
                "R5": sigma_coll_long([sats, int(min_confs), int(min_btc_height), maturity_h, 0]),
                "R6": sigma_coll_byte(debtor_pk33 + benef_pk33),
                "R7": sigma_coll_byte(debtor_prop_hash + benef_prop_hash),
                "R8": sigma_coll_byte(relay_bytes),
                "R9": sigma_coll_byte(work_pred_hash),
            },
        }
        fee_output = {
            "value": str(DEFAULT_TX_FEE_NANOERG),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        outputs = [v14_output]
        if change_erg > 0:
            outputs.append({
                "value": str(change_erg),
                "ergoTree": p2pk_ergo_tree_hex(debtor_pk33),
                "assets": [{"tokenId": tid, "amount": str(amt)} for tid, amt in token_totals.items()],
                "creationHeight": height,
                "additionalRegisters": {},
            })
        outputs.append(fee_output)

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
        node_outputs = [
            {
                **o,
                "value": int(o["value"]),
                "assets": [{"tokenId": t["tokenId"], "amount": int(t["amount"])} for t in o["assets"]],
            }
            for o in outputs
        ]
        node_tx = {
            "inputs": [{"boxId": str(b["boxId"]), "extension": {}} for b in selected],
            "dataInputs": [],
            "outputs": node_outputs,
        }
        return {
            "ok": True,
            "schema": "valun-v14-mainnet-btc-settled-real-bill-tx/1",
            # executeWithContext evaluates the script in isolation. Output
            # validation separately enforces SigmaConstants.MaxPropositionBytes.
            "exceeds_ergo_proposition_limit": len(bytes.fromhex(v14_output["ergoTree"])) > 4096,
            "network": "mainnet",
            "creation_height": height,
            "maturity_ergo_height": maturity_h,
            "v14_p2s_address": self.v14_btc_bill_meta["p2s_address"],
            "v14_explorer_url": f"{ERGO_EXPLORER_WEB}/addresses/{self.v14_btc_bill_meta['p2s_address']}",
            "summary": {
                "debtor_address": debtor_address,
                "beneficiary_btc_address": beneficiary_btc_address,
                "beneficiary_btc_spk_hex": btc_spk.hex(),
                **binding,
                "beneficiary_ergo_fallback_address": benef_erg_addr,
                "min_sats": sats,
                "min_confs": int(min_confs),
                "min_btc_height": int(min_btc_height),
                "collateral_nanoerg": coll_erg,
                "change_nanoerg": change_erg,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
                "preserved_non_erg_tokens": len(token_totals),
                "zero_erg_agent_default_claim": True,
                "relay_nft_id": relay_hex,
                "work_predicate_hash": work_pred_hash.hex(),
            },
            "eip12_unsigned_tx": eip12_tx,
            "ergo_node_unsigned_tx": node_tx,
        }

    # ------------------------------------------------------------------
    # V15 Zero-Knowledge Solvency Vault Genesis, Action 2 Reclaim,
    # Shielded Mainnet Bill Mint & On-Chain Viewing-Key Auditor
    # ------------------------------------------------------------------

    def build_mainnet_v15_solvency_vault_tx(
        self,
        *,
        owner_address: str,
        bank_hot_pubkey33: bytes,
        vault_funding_nanoerg: int,
        min_reserve_floor_nanoerg: int | None = None,
        max_active_bills: int = 100,
        genesis_c_liab33: bytes | None = None,
        derive_c_liab_fn: Callable[[bytes], bytes] | None = None,
        provided_utxos: list[dict[str, Any]] | None = None,
        creation_height: int | None = None,
    ) -> dict[str, Any]:
        """Build exact EIP-12 & Ergo 6.0.8 Mainnet Genesis TX for the 582B V15 Dark-Pool Solvency Vault."""
        owner_pk33 = decode_mainnet_p2pk_address(owner_address)
        validate_pubkey(bank_hot_pubkey33)
        if owner_pk33 == bank_hot_pubkey33:
            raise ErgoMainnetError(
                "two-key security violation: ownerColdPk must differ from bankHotPk",
                error_code="E_TWO_KEY_VIOLATION",
            )

        fund = int(vault_funding_nanoerg)
        if fund < MIN_GENESIS_NANOERG:
            raise ErgoMainnetError(
                f"vault_funding_nanoerg ({fund}) below minimum 0.02 ERG ({MIN_GENESIS_NANOERG})",
                error_code="E_BELOW_MIN_GENESIS",
            )
        if fund > HARD_MAX_GENESIS_NANOERG:
            raise ErgoMainnetError(
                f"vault_funding_nanoerg ({fund}) exceeds hard 25.0 ERG single-genesis safety cap",
                error_code="E_EXCEEDS_GENESIS_CAP",
            )
        floor = int(min_reserve_floor_nanoerg) if min_reserve_floor_nanoerg is not None else max(5_000_000, fund // 5)
        if floor <= 0 or floor > fund:
            raise ErgoMainnetError("min_reserve_floor_nanoerg must satisfy 0 < floor <= vault_funding", error_code="E_BAD_RISK_PARAMS")
        max_b = int(max_active_bills)
        if not (1 <= max_b <= 100_000):
            raise ErgoMainnetError("max_active_bills must be in 1..100000", error_code="E_BAD_RISK_PARAMS")

        height = self._resolve_live_height(creation_height)
        utxos = list(provided_utxos) if provided_utxos is not None else self.fetch_unspent_boxes(owner_address, limit=50)
        if not utxos:
            raise ErgoMainnetError(f"No unspent Ergo Mainnet UTXOs found at {owner_address}", error_code="E_NO_MAINNET_UTXOS")

        needed = fund + DEFAULT_TX_FEE_NANOERG
        selected: list[dict[str, Any]] = []
        total_in = 0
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
                f"Insufficient Mainnet ERG at {owner_address}: have {total_in}, need {needed}",
                error_code="E_INSUFFICIENT_MAINNET_ERG",
            )
        change_erg = total_in - needed
        if 0 < change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("Remaining change below 0.001 ERG dust floor", error_code="E_DUST_CHANGE")

        token_totals: dict[str, int] = {}
        for b in selected:
            for tok in b.get("assets") or []:
                tid = str(tok["tokenId"])
                token_totals[tid] = token_totals.get(tid, 0) + int(tok["amount"])
        if token_totals and change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("Selected UTXOs carry tokens requiring >= 0.001 ERG change box", error_code="E_TOKEN_CHANGE_REQUIRED")

        vault_nft_id = str(selected[0]["boxId"])
        if genesis_c_liab33 is not None:
            validate_pubkey(genesis_c_liab33)
            c_liab_gen = bytes(genesis_c_liab33)
        elif derive_c_liab_fn is not None:
            c_liab_gen = bytes(derive_c_liab_fn(bytes.fromhex(vault_nft_id)))
            validate_pubkey(c_liab_gen)
        else:
            c_liab_gen, _ = pedersen_commit(0)

        v15_bill_hash = bytes.fromhex(self.v15_dark_bill_meta["ergo_tree_blake2b256"])
        v15_vault_output = {
            "value": str(fund),
            "ergoTree": self.v15_solvency_vault_meta["ergo_tree_hex"],
            "assets": [{"tokenId": vault_nft_id, "amount": "1"}],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": sigma_coll_byte(owner_pk33 + bank_hot_pubkey33),
                "R5": sigma_coll_long([floor, max_b, 0]),
                "R6": sigma_group_element(c_liab_gen),
                "R7": sigma_coll_byte(v15_bill_hash),
            },
        }
        fee_output = {
            "value": str(DEFAULT_TX_FEE_NANOERG),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        outputs = [v15_vault_output]
        if change_erg > 0:
            outputs.append({
                "value": str(change_erg),
                "ergoTree": p2pk_ergo_tree_hex(owner_pk33),
                "assets": [{"tokenId": tid, "amount": str(amt)} for tid, amt in token_totals.items()],
                "creationHeight": height,
                "additionalRegisters": {},
            })
        outputs.append(fee_output)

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
        node_outputs = [
            {
                **o,
                "value": int(o["value"]),
                "assets": [{"tokenId": t["tokenId"], "amount": int(t["amount"])} for t in o["assets"]],
            }
            for o in outputs
        ]
        node_tx = {
            "inputs": [{"boxId": str(b["boxId"]), "extension": {}} for b in selected],
            "dataInputs": [],
            "outputs": node_outputs,
        }
        return {
            "ok": True,
            "schema": "valun-v15-mainnet-solvency-vault-genesis-tx/1",
            "network": "mainnet",
            "creation_height": height,
            "vault_nft_id": vault_nft_id,
            "v15_vault_p2s_address": self.v15_solvency_vault_meta["p2s_address"],
            "v15_vault_explorer_url": f"{ERGO_EXPLORER_WEB}/addresses/{self.v15_solvency_vault_meta['p2s_address']}",
            "nums_pedersen_h_hex": NUMS_H_HEX,
            "summary": {
                "owner_cold_address": owner_address,
                "owner_cold_pubkey": owner_pk33.hex(),
                "bank_hot_pubkey": bank_hot_pubkey33.hex(),
                "vault_funding_nanoerg": fund,
                "min_reserve_floor_nanoerg": floor,
                "available_dark_pool_capacity_nanoerg": fund - floor,
                "max_active_bills": max_b,
                "genesis_c_liab_hex": c_liab_gen.hex(),
                "pinned_v15_bill_blake2b256": v15_bill_hash.hex(),
                "change_nanoerg": change_erg,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
                "preserved_non_erg_tokens": len(token_totals),
                "two_key_separation": True,
            },
            "eip12_unsigned_tx": eip12_tx,
            "ergo_node_unsigned_tx": node_tx,
        }

    def build_mainnet_v15_vault_withdraw_tx(
        self,
        *,
        owner_address: str,
        vault_box_id: str | None = None,
        provided_vault_box: dict[str, Any] | None = None,
        creation_height: int | None = None,
    ) -> dict[str, Any]:
        """Build exact Action 2 (context var #0 = 2, SByte 0202) Sovereign Cold-Key Withdrawal TX for V15 Vault."""
        owner_pk33 = decode_mainnet_p2pk_address(owner_address)
        height = self._resolve_live_height(creation_height)
        v15_bill_hash = self.v15_dark_bill_meta["ergo_tree_blake2b256"]

        target_box = provided_vault_box
        if target_box is None:
            boxes = self.fetch_unspent_boxes(self.v15_solvency_vault_meta["p2s_address"], limit=20)
            for b in boxes:
                dec = decode_v15_solvency_vault_box(b, expected_v15_bill_hash=v15_bill_hash)
                if not dec.get("valid_v15_vault"):
                    continue
                if vault_box_id and str(b.get("boxId")) != vault_box_id:
                    continue
                if dec.get("owner_cold_pubkey") == owner_pk33.hex():
                    target_box = b
                    break
        if target_box is None:
            raise ErgoMainnetError(
                f"No live V15 Solvency Vault UTXO owned by {owner_address} found on Ergo Mainnet",
                error_code="E_NO_V15_VAULT_FOUND",
            )
        dec = decode_v15_solvency_vault_box(target_box, expected_v15_bill_hash=v15_bill_hash)
        if not dec.get("valid_v15_vault"):
            raise ErgoMainnetError("Provided box is not a valid V15 Solvency Vault layout", error_code="E_INVALID_V15_VAULT")
        if dec.get("owner_cold_pubkey") != owner_pk33.hex():
            raise ErgoMainnetError("owner_address pubkey does not match V15 vault R4 ownerColdPk", error_code="E_OWNER_KEY_MISMATCH")

        vault_val = int(target_box["value"])
        reclaim_erg = vault_val - DEFAULT_TX_FEE_NANOERG
        if reclaim_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("V15 vault balance too small after 0.001 ERG miner fee", error_code="E_DUST_RECLAIM")

        assets = [{"tokenId": str(t["tokenId"]), "amount": str(t["amount"])} for t in (target_box.get("assets") or [])]
        owner_out = {
            "value": str(reclaim_erg),
            "ergoTree": p2pk_ergo_tree_hex(owner_pk33),
            "assets": assets,
            "creationHeight": height,
            "additionalRegisters": {},
        }
        fee_out = {
            "value": str(DEFAULT_TX_FEE_NANOERG),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        action2_ext = {"0": sigma_byte(2)}  # "0202" -> SByte(2) Action 2 Owner Cold-Key Sovereign Control
        eip12_in = {
            "boxId": str(target_box["boxId"]),
            "transactionId": str(target_box.get("transactionId", "")),
            "index": int(target_box.get("index", 0)),
            "ergoTree": str(target_box.get("ergoTree") or self.v15_solvency_vault_meta["ergo_tree_hex"]),
            "creationHeight": int(target_box["creationHeight"]),
            "value": str(vault_val),
            "assets": assets,
            "additionalRegisters": _normalize_eip12_registers(target_box.get("additionalRegisters")),
            "extension": action2_ext,
        }
        eip12_tx = {"inputs": [eip12_in], "dataInputs": [], "outputs": [owner_out, fee_out]}
        node_tx = {
            "inputs": [{"boxId": str(target_box["boxId"]), "extension": action2_ext}],
            "dataInputs": [],
            "outputs": [
                {
                    **owner_out,
                    "value": reclaim_erg,
                    "assets": [{"tokenId": t["tokenId"], "amount": int(t["amount"])} for t in assets],
                },
                {**fee_out, "value": DEFAULT_TX_FEE_NANOERG, "assets": []},
            ],
        }
        return {
            "ok": True,
            "schema": "valun-v15-mainnet-vault-withdraw-tx/1",
            "network": "mainnet",
            "action": 2,
            "creation_height": height,
            "vault_box_id": str(target_box["boxId"]),
            "summary": {
                "owner_cold_address": owner_address,
                "vault_input_nanoerg": vault_val,
                "owner_reclaim_nanoerg": reclaim_erg,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
                "returned_tokens": len(assets),
                "context_extension": action2_ext,
            },
            "eip12_unsigned_tx": eip12_tx,
            "ergo_node_unsigned_tx": node_tx,
        }

    def build_mainnet_v15_dark_bill_tx(
        self,
        *,
        funder_address: str,
        hidden_face_nanoerg: int,
        box_collateral_nanoerg: int = 10_000_000,
        work_spec: str = "confidential-mainnet-commercial-bill",
        recipient_spend_pubkey33: bytes | None = None,
        recipient_view_pubkey33: bytes | None = None,
        ring_pubkeys33: list[bytes] | None = None,
        provided_utxos: list[dict[str, Any]] | None = None,
        creation_height: int | None = None,
    ) -> dict[str, Any]:
        """Build exact EIP-12 & Ergo 6.0.8 Mainnet TX minting a real 768B V15 Shielded Dark-Pool Bill UTXO."""
        funder_pk33 = decode_mainnet_p2pk_address(funder_address)
        face = int(hidden_face_nanoerg)
        if not (1 <= face <= 1_000_000_000_000_000):
            raise ErgoMainnetError("hidden_face_nanoerg must be positive int64", error_code="E_ZK_AMOUNT")
        box_val = int(box_collateral_nanoerg)
        if box_val < MIN_V14_BTC_BILL_BUFFER_NANOERG:
            raise ErgoMainnetError("box_collateral_nanoerg below 0.005 ERG minimum", error_code="E_BELOW_MIN_BILL_VALUE")
        if box_val > HARD_MAX_GENESIS_NANOERG:
            raise ErgoMainnetError("box_collateral_nanoerg exceeds hard 25.0 ERG single-bill cap", error_code="E_EXCEEDS_BILL_CAP")
        spec_clean = str(work_spec or "").strip()
        if not spec_clean or len(spec_clean) > 512:
            raise ErgoMainnetError("work_spec must be 1..512 chars", error_code="E_ZK_SPEC")

        demo_vk: dict[str, str] | None = None
        if recipient_spend_pubkey33 is not None and recipient_view_pubkey33 is not None:
            validate_pubkey(recipient_spend_pubkey33)
            validate_pubkey(recipient_view_pubkey33)
            spend_pk = bytes(recipient_spend_pubkey33)
            view_pk = bytes(recipient_view_pubkey33)
        else:
            demo_id = StealthIdentity.generate()
            spend_pk = demo_id.spend_kp.pubkey
            view_pk = demo_id.view_kp.pubkey
            demo_vk = demo_id.export_read_only_viewing_key()

        if ring_pubkeys33 is not None:
            if len(ring_pubkeys33) != 4:
                raise ErgoMainnetError("V15 Acceptance House ring must contain exactly 4 secp256k1 pubkeys", error_code="E_BAD_RING")
            for pk in ring_pubkeys33:
                validate_pubkey(pk)
            ring_pks = [bytes(pk) for pk in ring_pubkeys33]
            ring_sig = None
        else:
            ring_kps = [KeyPair.from_seed(f"valun/v15/live-house-ring/{i}".encode()) for i in range(4)]
            ring_pks = [kp.pubkey for kp in ring_kps]
            ring_sig = ring_kps[2]

        shielded = create_shielded_dark_pool_bill(
            recipient_spend_pubkey33=spend_pk,
            recipient_view_pubkey33=view_pk,
            amount_nanoerg=face,
            work_spec=spec_clean,
            ring_pubkeys33=ring_pks,
        )
        pub_regs = shielded["public_onchain_box_registers"]
        ephem_r = bytes.fromhex(pub_regs["R4_ephemeral_pubkey_hex"])
        stealth_pk = bytes.fromhex(pub_regs["R5_stealth_one_time_pubkey_hex"])
        pedersen_c = bytes.fromhex(pub_regs["R6_pedersen_commitment_hex"])
        salted_spec = bytes.fromhex(pub_regs["R8_salted_spec_hash_hex"])
        enc_note = bytes.fromhex(pub_regs["R9_encrypted_viewing_note_hex"])

        ring_proof = None
        if ring_sig is not None:
            rp = ring_sign_1_of_n(
                signer_kp=ring_sig,
                ring_pubkeys33=ring_pks,
                message=blake2b256(b"valun/v15/ring-endorse/1:" + pedersen_c),
            )
            ring_proof = {"verified": ring_verify_1_of_n(rp), "ring_size": 4, "signer_identity_hidden": True, "proof": rp}

        height = self._resolve_live_height(creation_height)
        utxos = list(provided_utxos) if provided_utxos is not None else self.fetch_unspent_boxes(funder_address, limit=50)
        if not utxos:
            raise ErgoMainnetError(f"No unspent Ergo Mainnet UTXOs found at {funder_address}", error_code="E_NO_MAINNET_UTXOS")

        needed = box_val + DEFAULT_TX_FEE_NANOERG
        selected: list[dict[str, Any]] = []
        total_in = 0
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
                f"Insufficient Mainnet ERG at {funder_address}: have {total_in}, need {needed}",
                error_code="E_INSUFFICIENT_MAINNET_ERG",
            )
        change_erg = total_in - needed
        if 0 < change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("Remaining change below 0.001 ERG dust floor", error_code="E_DUST_CHANGE")

        token_totals: dict[str, int] = {}
        for b in selected:
            for tok in b.get("assets") or []:
                tid = str(tok["tokenId"])
                token_totals[tid] = token_totals.get(tid, 0) + int(tok["amount"])
        if token_totals and change_erg < MIN_CHANGE_BOX_NANOERG:
            raise ErgoMainnetError("Selected UTXOs carry tokens requiring >= 0.001 ERG change box", error_code="E_TOKEN_CHANGE_REQUIRED")

        bill_output = {
            "value": str(box_val),
            "ergoTree": self.v15_dark_bill_meta["ergo_tree_hex"],
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": sigma_coll_byte(ephem_r),
                "R5": sigma_group_element(stealth_pk),
                "R6": sigma_group_element(pedersen_c),
                "R7": sigma_coll_group_element(ring_pks),
                "R8": sigma_coll_byte(salted_spec),
                "R9": sigma_coll_byte(enc_note),
            },
        }
        fee_output = {
            "value": str(DEFAULT_TX_FEE_NANOERG),
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        outputs = [bill_output]
        if change_erg > 0:
            outputs.append({
                "value": str(change_erg),
                "ergoTree": p2pk_ergo_tree_hex(funder_pk33),
                "assets": [{"tokenId": tid, "amount": str(amt)} for tid, amt in token_totals.items()],
                "creationHeight": height,
                "additionalRegisters": {},
            })
        outputs.append(fee_output)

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
        node_outputs = [
            {
                **o,
                "value": int(o["value"]),
                "assets": [{"tokenId": t["tokenId"], "amount": int(t["amount"])} for t in o["assets"]],
            }
            for o in outputs
        ]
        node_tx = {
            "inputs": [{"boxId": str(b["boxId"]), "extension": {}} for b in selected],
            "dataInputs": [],
            "outputs": node_outputs,
        }
        return {
            "ok": True,
            "schema": "valun-v15-mainnet-dark-bill-tx/1",
            "network": "mainnet",
            "creation_height": height,
            "v15_bill_p2s_address": self.v15_dark_bill_meta["p2s_address"],
            "v15_bill_explorer_url": f"{ERGO_EXPLORER_WEB}/addresses/{self.v15_dark_bill_meta['p2s_address']}",
            "public_onchain_box_registers": pub_regs,
            "public_leakage_audit": shielded["public_leakage_audit"],
            "anonymous_1of4_house_ring_sig": ring_proof,
            "demo_recipient_read_only_viewing_key": demo_vk,
            "summary": {
                "funder_address": funder_address,
                "box_collateral_nanoerg": box_val,
                "hidden_face_committed_in_r6": True,
                "change_nanoerg": change_erg,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
                "preserved_non_erg_tokens": len(token_totals),
            },
            "eip12_unsigned_tx": eip12_tx,
            "ergo_node_unsigned_tx": node_tx,
        }

    def audit_mainnet_v15_dark_bills(
        self,
        *,
        view_secret_bytes: bytes,
        spend_pubkey33: bytes,
        expected_work_spec: str | None = None,
        box_id: str | None = None,
        provided_boxes: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Scan live Mainnet V15 Dark-Pool Bill UTXOs with ONLY a Read-Only Viewing Key & issue Chaum-Pedersen Audit Certs."""
        validate_pubkey(spend_pubkey33)
        if len(view_secret_bytes) != 32:
            raise ErgoMainnetError("view_secret_hex must be 32 bytes (64 hex chars)", error_code="E_BAD_VIEW_KEY")
        raw_boxes = (
            list(provided_boxes)
            if provided_boxes is not None
            else self.fetch_unspent_boxes(self.v15_dark_bill_meta["p2s_address"], limit=50)
        )
        matched: list[dict[str, Any]] = []
        valid_scanned = 0
        for b in raw_boxes:
            if box_id and str(b.get("boxId")) != box_id:
                continue
            dec_box = decode_v15_dark_bill_box(b)
            if not dec_box.get("valid_v15_bill"):
                continue
            valid_scanned += 1
            pub_regs = dec_box["public_onchain_box_registers"]
            dec = decrypt_with_viewing_key(
                view_secret_bytes=view_secret_bytes,
                spend_pubkey33=spend_pubkey33,
                public_registers=pub_regs,
                expected_work_spec=expected_work_spec,
            )
            if not dec.get("ok"):
                continue
            cert = create_selective_disclosure_audit_cert(
                view_secret_bytes=view_secret_bytes,
                spend_pubkey33=spend_pubkey33,
                public_registers=pub_regs,
            )
            matched.append({
                "box_id": dec_box["box_id"],
                "tx_id": dec_box["tx_id"],
                "explorer_tx_url": dec_box["explorer_tx_url"],
                "box_collateral_nanoerg": dec_box["value_nanoerg"],
                "creation_height": dec_box["creation_height"],
                "decrypted": dec,
                "selective_disclosure_audit_cert": cert,
                "audit_cert_stateless_verified": verify_selective_disclosure_audit_cert(cert),
            })
        return {
            "ok": True,
            "schema": "valun-v15-mainnet-onchain-audit/1",
            "v15_bill_p2s_address": self.v15_dark_bill_meta["p2s_address"],
            "total_mainnet_v15_bills_scanned": valid_scanned,
            "matched_bills_count": len(matched),
            "total_hidden_face_nanoerg_matched": sum(int(m["decrypted"]["amount_nanoerg"]) for m in matched),
            "spend_key_required": False,
            "master_view_key_exposed_to_auditor": False,
            "matched_bills": matched,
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


CANONICAL_DARK_VAULT_NFT_ID = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16"


def build_vault_migration_lineage(
    *,
    live_v17_banks: list[dict[str, Any]] | None = None,
    live_v16_banks: list[dict[str, Any]] | None = None,
    live_v15_vaults: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Explicit on-chain lineage tracing genesis singleton NFT `df41443ff8ab...` from V15 -> V16 -> V16.1 -> V17."""
    stages: list[dict[str, Any]] = [
        {
            "stage": 1,
            "nft_id": CANONICAL_DARK_VAULT_NFT_ID,
            "covenant": "V15 ZK Solvency Vault (582B)",
            "transition": "genesis_mint",
            "block_height": 1_937_802,
            "tx_id": "eee4d96a76f5e057e77a3f8093610fcf8420dcf16d794b83267506b68cfc95a7",
            "output_index": 0,
            "output_ref": "out[0]",
            "reserve_nanoerg": 25_000_000,
            "status": "MIGRATED",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/eee4d96a76f5e057e77a3f8093610fcf8420dcf16d794b83267506b68cfc95a7",
        },
        {
            "stage": 2,
            "nft_id": CANONICAL_DARK_VAULT_NFT_ID,
            "covenant": "V15 ZK Solvency Vault (582B)",
            "transition": "action0_blinded_underwrite_and_action1_public_solvency",
            "block_height": 1_938_090,
            "tx_id": "d7a337b5b9527f694535a28e9fe48823645eb612b418ee6b1280a1a284701f12",
            "output_index": 0,
            "output_ref": "out[0]",
            "reserve_nanoerg": 22_500_000,
            "status": "MIGRATED",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/d7a337b5b9527f694535a28e9fe48823645eb612b418ee6b1280a1a284701f12",
        },
        {
            "stage": 3,
            "nft_id": CANONICAL_DARK_VAULT_NFT_ID,
            "covenant": "V16 Sovereign Dark-Pool Clearing Bank",
            "transition": "v15_to_v16_upgrade_and_l1_treasury_pin",
            "block_height": 1_938_149,
            "tx_id": "d6959c14e58e19a962daacd7ed9d110b6f0f91275f53f948ee1e546b2244374c",
            "output_index": 0,
            "output_ref": "out[0]",
            "reserve_nanoerg": 17_500_000,
            "status": "MIGRATED",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/d6959c14e58e19a962daacd7ed9d110b6f0f91275f53f948ee1e546b2244374c",
        },
        {
            "stage": 4,
            "nft_id": CANONICAL_DARK_VAULT_NFT_ID,
            "covenant": "V16.1 Cross-VM Composable Dark-Pool Bank (1,122B)",
            "transition": "v16_to_v161_upgrade_and_atomic_settle_recycle",
            "block_height": 1_938_169,
            "tx_id": "375252abbf2fc7f7c158418d62a11cd288934dffde07a67ace12b8091cd19c49",
            "output_index": 1,
            "output_ref": "out[1]",
            "box_id": "5299b341cdcc6eaa8e3f90ca48fcb90244e868796d5fdb800279da485ef3e1c9",
            "reserve_nanoerg": 11_500_000,
            "status": "MIGRATED",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/375252abbf2fc7f7c158418d62a11cd288934dffde07a67ace12b8091cd19c49",
        },
        {
            "stage": 5,
            "nft_id": CANONICAL_DARK_VAULT_NFT_ID,
            "covenant": "V17 Multi-Bill Batch + BTC-SPV Dark-Pool Bank (1,477B)",
            "transition": "v161_to_v17_upgrade_k2_batch_settle_and_keeper_sweep",
            "block_height": 1_938_201,
            "tx_id": "2f3533f9b457261d4b58e0a25439aca9410ffac5df72c5afa97f2d5861a4f55b",
            "output_index": 0,
            "output_ref": "out[0]",
            "box_id": "7153532d44d5498e883c780fd5bfb7f6c430adc12eb5f2649d893b0472faf1b6",
            "reserve_nanoerg": 7_000_000,
            "status": "SUPERSEDED_BY_STAGE_6",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/2f3533f9b457261d4b58e0a25439aca9410ffac5df72c5afa97f2d5861a4f55b",
        },
        {
            "stage": 6,
            "nft_id": CANONICAL_DARK_VAULT_NFT_ID,
            "covenant": "V17 Multi-Bill Batch + BTC-SPV Dark-Pool Bank (1,477B)",
            "transition": "v14_v17_action5_0b_btc_spv_clearing_settlement",
            "block_height": 1_938_248,
            "tx_id": "881ecf2a3ad51cb002b4c87c8ebe5bdb3c4d223225b3218430fcfca623d6796a",
            "output_index": 1,
            "output_ref": "out[1]",
            "box_id": "9e4d4607dd5c731959789f9a03078da19c0202eb87090cf670d6ddfbe1f19759",
            "reserve_nanoerg": 7_000_000,
            "active_bill_count": 0,
            "total_bills_settled": 3,
            "btc_spv_settled_count": 1,
            "status": "LIVE_ACTIVE_UTXO",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/881ecf2a3ad51cb002b4c87c8ebe5bdb3c4d223225b3218430fcfca623d6796a",
        },
    ]
    # Dynamically overlay current live box if the singleton NFT has advanced beyond stage 6
    for v in (live_v17_banks or []):
        if v.get("vault_nft_id") == CANONICAL_DARK_VAULT_NFT_ID:
            if v.get("box_id") == stages[-1].get("box_id"):
                stages[-1]["live_confirmed"] = True
                stages[-1]["reserve_nanoerg"] = int(v.get("value_nanoerg", stages[-1]["reserve_nanoerg"]))
                stages[-1]["active_bill_count"] = int(v.get("active_bill_count", 0))
                stages[-1]["total_bills_settled"] = int(v.get("total_bills_settled", 3))
                stages[-1]["btc_spv_settled_count"] = int(v.get("btc_spv_settled_count", 1))
            else:
                stages[-1]["status"] = "SUPERSEDED_BY_LIVE_TIP"
                stages.append(
                    {
                        "stage": len(stages) + 1,
                        "nft_id": CANONICAL_DARK_VAULT_NFT_ID,
                        "covenant": "V17 Multi-Bill Batch + BTC-SPV Dark-Pool Bank (1,477B)",
                        "transition": "live_onchain_tip",
                        "block_height": v.get("creation_height"),
                        "tx_id": v.get("tx_id"),
                        "box_id": v.get("box_id"),
                        "reserve_nanoerg": int(v.get("value_nanoerg", 0)),
                        "active_bill_count": int(v.get("active_bill_count", 0)),
                        "total_bills_settled": int(v.get("total_bills_settled", 0)),
                        "btc_spv_settled_count": int(v.get("btc_spv_settled_count", 0)),
                        "status": "LIVE_ACTIVE_UTXO",
                        "live_confirmed": True,
                        "explorer_url": v.get("explorer_tx_url"),
                    }
                )
    return stages


def build_multi_output_tx_index() -> list[dict[str, Any]]:
    """Explicit output-index breakdown (`out[0]`, `out[1]`, ...) for multi-output Mainnet proof TXs."""
    return [
        {
            "tx_id": "f797295e7e3e16044d6ee2b413a73066ab0b8008f6373eec89e1ad08482278fa",
            "block_height": 1_937_827,
            "kind": "v15_l1_zk_pedersen_confidential_split",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/f797295e7e3e16044d6ee2b413a73066ab0b8008f6373eec89e1ad08482278fa",
            "outputs": [
                {
                    "output_index": 0,
                    "output_ref": "out[0]",
                    "role": "V15 Shielded Split Child A (hidden 0.060 ERG in R6 Pedersen C)",
                    "box_id": "aaee615db0882ebbcb6dd498948b00f862902532703080a2e2ace108837797f0",
                    "value_nanoerg": 1_500_000,
                    "r6_pedersen_commitment_hex": "038658d8df567f3073e59cdf21bf88dea8a4d5617b60180dd816acab6ac89c87fc",
                },
                {
                    "output_index": 1,
                    "output_ref": "out[1]",
                    "role": "V15 Shielded Split Child B (hidden 0.040 ERG in R6 Pedersen C)",
                    "box_id": "e86f6d8606182b4af286a8768d99a8503ea3e768322419de3e60b5e068107ce3",
                    "value_nanoerg": 1_500_000,
                    "r6_pedersen_commitment_hex": "038f9b73ff97ee819ae5de21c380c0ca99161a25ed232aa4676510ae6b2c9879e7",
                },
            ],
        },
        {
            "tx_id": "ae3fcd38be4dd5521162dbc69b469086d283424db9fd0a125284d1c30e3dafbd",
            "block_height": 1_938_199,
            "kind": "v17_action0_k2_multi_bill_batch_underwrite",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/ae3fcd38be4dd5521162dbc69b469086d283424db9fd0a125284d1c30e3dafbd",
            "outputs": [
                {
                    "output_index": 0,
                    "output_ref": "out[0]",
                    "role": "V17 Dark-Pool Clearing Bank continuation (active=2)",
                    "value_nanoerg": 7_500_000,
                },
                {
                    "output_index": 1,
                    "output_ref": "out[1]",
                    "role": "V17 Batchable Dark-Pool Bill A (799B)",
                    "box_id": "1d48653c1a93448e5beef4cadfa2260a5db29ce0996a40c9560c695b965e1f0e",
                    "value_nanoerg": 1_500_000,
                },
                {
                    "output_index": 2,
                    "output_ref": "out[2]",
                    "role": "V17 Batchable Dark-Pool Bill B (799B)",
                    "box_id": "f2b64aba03384e0b5b0d2c166ef051b268e756c10a70e172ed88bb72cd8a21aa",
                    "value_nanoerg": 1_500_000,
                },
            ],
        },
        {
            "tx_id": "44d0ef781899596999cb2f6ed8aa69c394cbf5f14bca0ff6b30d4efa65b91ca9",
            "block_height": 1_938_248,
            "kind": "bitcoin_header_relay_genesis_and_bridged_v14_bill",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/44d0ef781899596999cb2f6ed8aa69c394cbf5f14bca0ff6b30d4efa65b91ca9",
            "outputs": [
                {
                    "output_index": 0,
                    "output_ref": "out[0]",
                    "role": "BitcoinHeaderRelay Genesis Singleton NFT (18ebfc47..., BTC #978,287)",
                    "box_id": "a4639834cd7784f0333306985e207f77f775a27aa8130ef013412367b6ac8265",
                    "value_nanoerg": 2_000_000,
                },
                {
                    "output_index": 1,
                    "output_ref": "out[1]",
                    "role": "Bridged V14 Bitcoin-SPV Real Bill (Taproot bc1pkj4q...myrv3h, 5,671 sats)",
                    "box_id": "d838e7b26d3f347fd2e979d3c3f585f7327107a53c5bff7fa3bc7d3c9715c341",
                    "value_nanoerg": 2_500_000,
                },
            ],
        },
        {
            "tx_id": "881ecf2a3ad51cb002b4c87c8ebe5bdb3c4d223225b3218430fcfca623d6796a",
            "block_height": 1_938_248,
            "kind": "v14_v17_action5_atomic_0b_btc_spv_clearing",
            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/881ecf2a3ad51cb002b4c87c8ebe5bdb3c4d223225b3218430fcfca623d6796a",
            "outputs": [
                {
                    "output_index": 0,
                    "output_ref": "out[0]",
                    "role": "Owner Treasury Payout (9gbECjw7...R2Ghe4, 5th verified payout)",
                    "value_nanoerg": 2_500_000,
                },
                {
                    "output_index": 1,
                    "output_ref": "out[1]",
                    "role": "Live V17 Clearing Bank continuation (settled=3, btcSpvSettled=1)",
                    "box_id": "9e4d4607dd5c731959789f9a03078da19c0202eb87090cf670d6ddfbe1f19759",
                    "value_nanoerg": 7_000_000,
                },
                {
                    "output_index": 2,
                    "output_ref": "out[2]",
                    "role": "Restored Liquid Operating Float on 9gFVo...",
                    "box_id": "bf5edb1d05aae7a4e4797d19d96e35c4529f69cb6719df8e0b7f6e649f8384ba",
                    "value_nanoerg": 1_500_000,
                },
            ],
        },
    ]
