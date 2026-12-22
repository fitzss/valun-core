"""Bitcoin key-path primitives. The pure Python curve operations are variable-time.

BIP340 signatures use a separate domain and wire format from Ergo Schnorr.
Use isolated signing hardware for valuable keys. Callers supply the message
(e.g. a BIP341 sighash) and must never reuse these keys in other protocols.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from .cbor import blake2b256
from .schnorr import N, P, CryptoError, _point_add, _point_mul, decode_point


def _require_bytes(value: bytes, size: int, name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != size:
        raise CryptoError(f"{name} must be {size} bytes")
    return value


def _be32(n: int) -> bytes:
    return n.to_bytes(32, "big")


def tagged_hash(tag: str, data: bytes) -> bytes:
    prefix = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(prefix + prefix + data).digest()


def _lift_x(xonly: bytes) -> tuple[int, int]:
    return decode_point(b"\x02" + _require_bytes(xonly, 32, "x-only key"))


def _normalized_secret(secret: bytes) -> tuple[int, bytes]:
    d = int.from_bytes(_require_bytes(secret, 32, "secret"), "big")
    if not 1 <= d < N:
        raise CryptoError("secret scalar out of range")
    point = _point_mul(d)
    if point is None:
        raise CryptoError("infinite public key")
    x, y = point
    return (N - d if y & 1 else d), _be32(x)


def bip340_pubkey(secret: bytes) -> bytes:
    """Return the x-only key. Scalars d and N-d represent the same BIP340 key."""
    return _normalized_secret(secret)[1]


def _challenge(r: bytes, pubkey: bytes, msg: bytes) -> int:
    return int.from_bytes(tagged_hash("BIP0340/challenge", r + pubkey + msg), "big") % N


def bip340_verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify a 64-byte BIP340 signature over an arbitrary byte string."""
    if not isinstance(msg, bytes) or not isinstance(sig, bytes) or len(sig) != 64:
        return False
    try:
        point = _lift_x(pubkey)
    except CryptoError:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= P or s >= N:
        return False
    e = _challenge(sig[:32], pubkey, msg)
    nonce = _point_add(_point_mul(s), _point_mul(-e, point))
    return nonce is not None and nonce[1] % 2 == 0 and nonce[0] == r


def bip340_sign(secret: bytes, msg: bytes, aux_rand: bytes | None = None) -> bytes:
    """Hedge the deterministic nonce with fresh auxiliary bytes by default.

    Pass bytes(32) for reproducible signing. Even if the RNG repeats, the
    normalized secret, public key and message all enter nonce derivation.
    """
    if not isinstance(msg, bytes):
        raise CryptoError("message must be bytes")
    d, pubkey = _normalized_secret(secret)
    if aux_rand is None:
        aux_rand = os.urandom(32)
    mask = tagged_hash("BIP0340/aux", _require_bytes(aux_rand, 32, "aux_rand"))
    masked = _be32(d ^ int.from_bytes(mask, "big"))
    rand = tagged_hash("BIP0340/nonce", masked + pubkey + msg)
    k = int.from_bytes(rand, "big") % N
    nonce = _point_mul(k)
    if nonce is None:
        raise CryptoError("zero BIP340 nonce")
    if nonce[1] & 1:
        k = N - k
    r = _be32(nonce[0])
    sig = r + _be32((k + _challenge(r, pubkey, msg) * d) % N)
    if not bip340_verify(pubkey, msg, sig):
        raise CryptoError("BIP340 signature self-check failed")
    return sig


def _tweak(internal_xonly: bytes, merkle_root: bytes) -> int:
    if not isinstance(merkle_root, bytes) or len(merkle_root) not in (0, 32):
        raise CryptoError("Taproot root must be empty or 32 bytes")
    t = int.from_bytes(tagged_hash("TapTweak", internal_xonly + merkle_root), "big")
    if t >= N:
        raise CryptoError("TapTweak exceeds scalar range")
    return t


def taproot_tweak_pubkey(internal_xonly: bytes, merkle_root: bytes = b"") -> tuple[int, bytes]:
    """Return (output parity, output x-only key) as in BIP341."""
    point = _lift_x(internal_xonly)
    output = _point_add(point, _point_mul(_tweak(internal_xonly, merkle_root)))
    if output is None:
        raise CryptoError("infinite Taproot output key")
    return output[1] & 1, _be32(output[0])


def taproot_tweak_seckey(secret: bytes, merkle_root: bytes = b"") -> bytes:
    """Return the BIP341 output scalar. BIP340 signing handles output parity."""
    d, internal = _normalized_secret(secret)
    tweaked = (d + _tweak(internal, merkle_root)) % N
    if not tweaked:
        raise CryptoError("zero Taproot output scalar")
    return _be32(tweaked)


def p2tr_scriptpubkey(output_xonly: bytes) -> bytes:
    _lift_x(output_xonly)
    return b"\x51\x20" + output_xonly


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def p2tr_address(output_xonly: bytes, hrp: str = "bc") -> str:
    """Encode a v1 witness program using BIP350 Bech32m."""
    if hrp not in ("bc", "tb", "bcrt"):
        raise CryptoError("expected Bitcoin HRP bc, tb or bcrt")
    _lift_x(output_xonly)
    # A 256-bit witness program needs four zero padding bits for 52 groups.
    padded = int.from_bytes(output_xonly, "big") << 4
    data = [1] + [(padded >> shift) & 31 for shift in range(255, -1, -5)]
    check = bech32_polymod(bech32_hrp_expand(hrp) + data + [0] * 6) ^ 0x2BC830A3
    checksum = [(check >> shift) & 31 for shift in range(25, -1, -5)]
    return hrp + "1" + "".join(BECH32_CHARSET[i] for i in data + checksum)


@dataclass(frozen=True, slots=True)
class Settlement:
    """A unique pre-issuance obligation. Use a fresh bill ID for each issuance.

    The final Ergo box ID depends on R4, so it cannot itself seed R4. V14
    separately binds that ID via its mandatory single OP_RETURN. Parties
    must recompute and compare R4 before acceptance. Collision resistance
    does not prevent reissuing identical terms or paying an address twice.
    """

    bill_id32: bytes
    vault_nft_id32: bytes
    work_pred_hash32: bytes
    amount_sats: int
    expiry_height: int

    def __post_init__(self) -> None:
        _require_bytes(self.bill_id32, 32, "bill ID")
        _require_bytes(self.vault_nft_id32, 32, "vault NFT ID")
        _require_bytes(self.work_pred_hash32, 32, "work predicate hash")
        if type(self.amount_sats) is not int or not 1 <= self.amount_sats <= 2_100_000_000_000_000:
            raise CryptoError("amount outside Bitcoin monetary range")
        if type(self.expiry_height) is not int or not 1 <= self.expiry_height < 1 << 32:
            raise CryptoError("expected positive uint32 expiry height")

    def commitment(self) -> bytes:
        return blake2b256(
            b"valun/v14/taproot-single-use/1:"
            + self.bill_id32 + self.vault_nft_id32 + self.work_pred_hash32
            + self.amount_sats.to_bytes(8, "big") + self.expiry_height.to_bytes(4, "big")
        )

    def output_key(self, internal_xonly: bytes) -> bytes:
        return taproot_tweak_pubkey(internal_xonly, self.commitment())[1]

    def tweaked_secret(self, secret: bytes) -> bytes:
        return taproot_tweak_seckey(secret, self.commitment())

    def scriptpubkey(self, internal_xonly: bytes) -> bytes:
        return p2tr_scriptpubkey(self.output_key(internal_xonly))

    def address(self, internal_xonly: bytes, hrp: str = "bc") -> str:
        return p2tr_address(self.output_key(internal_xonly), hrp)
