"""Focused unit tests for T2-P2P-OFFCURVE-PUBKEY-01: off-curve & malformed pubkeys raise P2PError(E_INVALID_PUBKEY)."""

from __future__ import annotations

import pytest

from valun_core.cbor import cbor_encode
from valun_core.p2p import P2PError, PeerCard, _normalize_pubkey33
from valun_core.schnorr import KeyPair

# x = 5 has no square root mod p on secp256k1 (5^3 + 7 = 132 is a non-residue mod p),
# so 0x02 || 5 (33 bytes) is syntactically compressed-length but off-curve.
OFFCURVE_PUBKEY33 = b"\x02" + (5).to_bytes(32, "big")
BAD_PREFIX_PUBKEY33 = b"\x04" + b"\x11" * 32
SHORT_PUBKEY = b"\x02" + b"\x11" * 31
ALL_ZERO_PUBKEY33 = b"\x00" * 33


@pytest.mark.parametrize(
    "bad_pubkey",
    [
        OFFCURVE_PUBKEY33,
        OFFCURVE_PUBKEY33.hex(),
        BAD_PREFIX_PUBKEY33,
        BAD_PREFIX_PUBKEY33.hex(),
        SHORT_PUBKEY,
        ALL_ZERO_PUBKEY33,
    ],
)
def test_normalize_pubkey33_rejects_invalid_and_offcurve_with_p2p_error(bad_pubkey: bytes | str) -> None:
    with pytest.raises(P2PError) as exc_info:
        _normalize_pubkey33(bad_pubkey, "bank_pubkey33")
    assert exc_info.value.error_code == "E_INVALID_PUBKEY"


def test_peer_card_from_cbor_rejects_offcurve_pubkey_as_e_invalid_pubkey() -> None:
    raw_cbor = cbor_encode(
        {
            0: 1,
            1: "peer-offcurve",
            2: OFFCURVE_PUBKEY33,
            3: "https://peer.example.invalid",
            4: ["offer"],
            5: 1_700_000_000_000,
            6: b"",
        }
    )
    with pytest.raises(P2PError) as exc_info:
        PeerCard.from_cbor(raw_cbor)
    assert exc_info.value.error_code == "E_INVALID_PUBKEY"


def test_normalize_pubkey33_accepts_valid_compressed_secp256k1_key() -> None:
    kp = KeyPair.from_secret(b"\x07" * 32)
    assert _normalize_pubkey33(kp.pubkey) == kp.pubkey
    assert _normalize_pubkey33(kp.pubkey.hex()) == kp.pubkey
