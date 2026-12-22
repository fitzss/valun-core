"""Pure-Python secp256k1 Strong Fiat-Shamir Schnorr signatures byte-for-byte compatible with Basis & ErgoScript.

Matches `contract/basis.es`, `contract/basis-token.es`, and `basis_core::impls::SchnorrVerifier`:
- Compressed 33-byte secp256k1 public keys (0x02 or 0x03 prefix).
- 65-byte signature: A33 || z32.
- Challenge: e = BLAKE2b256(A33 || message || pubkey33).
- Verification: g^z == A * X^e on secp256k1.
- ErgoScript signed-BigInt safety invariant: BOTH z[0] < 0x80 AND e[0] < 0x80
  (because ErgoScript's `byteArrayToBigInt` is signed two's-complement, and `.exp(negative)` throws).
  `schnorr_sign` retries hedged nonces with a distinct salt until both hold;
  `schnorr_verify` strictly rejects any signature where z[0] >= 0x80 or e[0] >= 0x80.
"""

from __future__ import annotations

import hmac
import os
from dataclasses import dataclass
from functools import lru_cache

from .cbor import blake2b256

# secp256k1 domain parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G: tuple[int, int] = (GX, GY)

Point = tuple[int, int] | None


class CryptoError(ValueError):
    """Raised on invalid secp256k1 keys or Schnorr signatures."""


def _modinv(a: int, m: int) -> int:
    return pow(a % m, m - 2, m)


def _point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * _modinv(2 * y1, P)) % P
    else:
        lam = ((y2 - y1) * _modinv(x2 - x1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


_B3 = 21
_TWO_N = 2 * N
_P_MINUS_2 = P - 2


def _rcb_add(
    x1: int, y1: int, z1: int, x2: int, y2: int, z2: int
) -> tuple[int, int, int]:
    """Complete projective addition on secp256k1 (a=0, b=7; Renes-Costello-Batina Alg. 7)."""
    p = P
    b3 = _B3
    t0 = (x1 * x2) % p
    t1 = (y1 * y2) % p
    t2 = (z1 * z2) % p
    t3 = ((x1 + y1) * (x2 + y2) - t0 - t1) % p
    t4 = ((y1 + z1) * (y2 + z2) - t1 - t2) % p
    y3 = ((x1 + z1) * (x2 + z2) - t0 - t2) % p
    t0 = (t0 + t0 + t0) % p
    t2 = (b3 * t2) % p
    z3 = (t1 + t2) % p
    t1 = (t1 - t2) % p
    y3 = (b3 * y3) % p
    x3 = (t3 * t1 - t4 * y3) % p
    y3 = (t1 * z3 + y3 * t0) % p
    z3 = (z3 * t4 + t0 * t3) % p
    return (x3, y3, z3)


def _rcb_dbl(x1: int, y1: int, z1: int) -> tuple[int, int, int]:
    """Exception-free projective doubling on secp256k1 (a=0, b=7; Renes-Costello-Batina Alg. 9)."""
    p = P
    b3 = _B3
    t0 = (y1 * y1) % p
    z3 = (t0 << 3) % p
    t1 = (y1 * z1) % p
    t2 = (b3 * ((z1 * z1) % p)) % p
    x3 = (t2 * z3) % p
    y3 = (t0 + t2) % p
    z3 = (t1 * z3) % p
    t0 = (t0 - 3 * t2) % p
    y3 = (t0 * y3 + x3) % p
    x3 = (((t0 * ((x1 * y1) % p)) % p) << 1) % p
    return (x3, y3, z3)


def _point_mul(k: int, p: Point = G) -> Point:
    """Fixed-256-bit Montgomery ladder scalar multiplication with complete RCB formulas.

    Normalizes scalar k mod N into a fixed 257-bit representative in [2^256, 2^257)
    (Joye-Tunstall k+N / k+2N selection) so bit 256 is always set, then runs an exact
    256-iteration branchless ladder using symmetric bitwise conditional swaps and
    homogeneous projective coordinates, finishing with public-exponent Fermat inversion.
    """
    if p is None:
        return None
    mod_p = P
    k_red = k % N
    k1 = k_red + N
    k2 = k_red + _TWO_N
    hi = (k1 >> 256) & 1
    m1 = -hi
    m0 = ~m1
    k_eff = (k1 & m1) | (k2 & m0)
    r0x, r0y, r0z = p[0] % mod_p, p[1] % mod_p, 1
    r1x, r1y, r1z = _rcb_dbl(r0x, r0y, r0z)
    swap = 0
    for i in range(255, -1, -1):
        bit = (k_eff >> i) & 1
        sw = bit ^ swap
        s1 = -sw
        s0 = ~s1
        r0x, r1x = (r0x & s0) | (r1x & s1), (r1x & s0) | (r0x & s1)
        r0y, r1y = (r0y & s0) | (r1y & s1), (r1y & s0) | (r0y & s1)
        r0z, r1z = (r0z & s0) | (r1z & s1), (r1z & s0) | (r0z & s1)
        swap = bit
        r1x, r1y, r1z = _rcb_add(r0x, r0y, r0z, r1x, r1y, r1z)
        r0x, r0y, r0z = _rcb_dbl(r0x, r0y, r0z)
    s1 = -swap
    s0 = ~s1
    r0x = (r0x & s0) | (r1x & s1)
    r0y = (r0y & s0) | (r1y & s1)
    r0z = (r0z & s0) | (r1z & s1)
    if r0z == 0:
        return None
    inv_z = pow(r0z, _P_MINUS_2, mod_p)
    return ((r0x * inv_z) % mod_p, (r0y * inv_z) % mod_p)


def encode_point(p: Point) -> bytes:
    """Serialize affine secp256k1 point to 33-byte compressed SEC1 format."""
    if p is None:
        raise CryptoError("point at infinity cannot be serialized")
    x, y = p
    prefix = 0x03 if (y & 1) else 0x02
    return bytes([prefix]) + x.to_bytes(32, "big")


def decode_point(data: bytes) -> tuple[int, int]:
    """Parse and strictly validate a 33-byte compressed secp256k1 point."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != 33:
        raise CryptoError("compressed secp256k1 point must be 33 bytes")
    return _decode_point_cached(bytes(data))


@lru_cache(maxsize=4096)
def _decode_point_cached(data: bytes) -> tuple[int, int]:
    prefix = data[0]
    if prefix not in (0x02, 0x03):
        raise CryptoError(f"invalid compressed point prefix 0x{prefix:02x}")
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        raise CryptoError("point x coordinate >= field prime P")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise CryptoError("point is not on secp256k1 curve")
    if (y & 1) != (prefix & 1):
        y = P - y
    return (x, y)


def validate_pubkey(pubkey: bytes) -> None:
    """Validate 33-byte compressed secp256k1 public key."""
    decode_point(pubkey)


def is_ergoscript_positive_be32(b: bytes) -> bool:
    """True iff byteArrayToBigInt(b) in ErgoScript is strictly non-negative (top bit clear)."""
    return len(b) == 32 and (b[0] & 0x80) == 0


def compute_challenge(a_bytes: bytes, message: bytes, pubkey: bytes) -> bytes:
    """Strong Fiat-Shamir challenge e = BLAKE2b256(a_bytes || message || pubkey)."""
    return blake2b256(a_bytes + message + pubkey)


@dataclass(frozen=True, slots=True)
class KeyPair:
    """Isolated secp256k1 keypair. Never expose `secret_bytes` to agent/LLM context."""

    secret_bytes: bytes
    pubkey: bytes

    @classmethod
    def generate(cls) -> KeyPair:
        while True:
            raw = os.urandom(32)
            s = int.from_bytes(raw, "big")
            if 1 <= s < N:
                return cls.from_secret(raw)

    @classmethod
    def from_seed(cls, seed: bytes, domain: str = "valun/key/1") -> KeyPair:
        """Deterministic key derivation for reproducible tests & offline fixtures."""
        ctr = 0
        while True:
            raw = blake2b256(domain.encode("utf-8") + b"\x00" + seed + ctr.to_bytes(4, "big"))
            s = int.from_bytes(raw, "big")
            if 1 <= s < N:
                return cls.from_secret(raw)
            ctr += 1

    @classmethod
    def from_secret(cls, secret_bytes: bytes) -> KeyPair:
        if len(secret_bytes) != 32:
            raise CryptoError("secret key must be 32 bytes")
        s = int.from_bytes(secret_bytes, "big")
        if not (1 <= s < N):
            raise CryptoError("secret scalar out of range [1, N-1]")
        pub = encode_point(_point_mul(s, G))
        return cls(secret_bytes=bytes(secret_bytes), pubkey=pub)

    def sign(self, message: bytes) -> bytes:
        return schnorr_sign(message, self.secret_bytes, self.pubkey)


def _nonce_aux_rand(aux_rand: bytes | None) -> bytes:
    """Sample once per proof so all commitments sharing a challenge vary together."""
    if aux_rand is None:
        aux_rand = os.urandom(32)
    if not isinstance(aux_rand, bytes) or len(aux_rand) != 32:
        raise CryptoError("aux_rand must be 32 bytes")
    return aux_rand


def hedged_nonce_scalar(
    secret_bytes32: bytes,
    pubkey33: bytes,
    message: bytes,
    *,
    domain: bytes,
    aux_rand: bytes | None = None,
    salt: bytes = b"",
) -> int:
    """Derive a nonzero scalar with BIP340-style masking and Valun BLAKE2b tags.

    Use a fixed domain per protocol and bind the full statement and leaf position
    in compound proofs. Explicit auxiliary bytes are for reproducible vectors.
    """
    if len(secret_bytes32) != 32 or len(pubkey33) != 33:
        raise CryptoError("nonce derivation requires a 32-byte secret and 33-byte public key")
    if not domain:
        raise CryptoError("nonce domain must be nonempty")
    aux_rand = _nonce_aux_rand(aux_rand)
    aux_mask = blake2b256(b"valun/hedged-nonce/aux/1:" + domain + aux_rand)
    masked_sk = (int.from_bytes(secret_bytes32, "big") ^ int.from_bytes(aux_mask, "big")).to_bytes(32, "big")
    prefix = b"valun/hedged-nonce/k/1:" + domain + masked_sk + pubkey33 + salt + blake2b256(message)
    for ctr in range(1 << 32):
        k = int.from_bytes(blake2b256(prefix + ctr.to_bytes(4, "big")), "big") % N
        if k:
            return k
    raise CryptoError("exhausted hedged nonce counter")


def schnorr_sign(
    message: bytes, secret_key: bytes, pubkey: bytes | None = None, *, aux_rand: bytes | None = None
) -> bytes:
    """Sign with fresh entropy or explicit 32-byte auxiliary data for test vectors.

    Return ErgoScript-compatible A33 || z32 with the high bits of z and e clear.
    """
    if len(secret_key) != 32:
        raise CryptoError("secret_key must be 32 bytes")
    s = int.from_bytes(secret_key, "big")
    if not (1 <= s < N):
        raise CryptoError("secret scalar out of range")
    derived_pub = encode_point(_point_mul(s, G))
    if pubkey is not None and pubkey != derived_pub:
        raise CryptoError("pubkey does not match secret_key")
    pub = derived_pub

    # Separate the ErgoScript sign-bit retries from the scalar's zero retry.
    aux_rand = _nonce_aux_rand(aux_rand)
    message = bytes(message)
    for counter in range(10_000):
        k = hedged_nonce_scalar(
            s.to_bytes(32, "big"), pub, message, domain=b"valun/schnorr/1",
            aux_rand=aux_rand, salt=counter.to_bytes(4, "big"),
        )
        a_point = _point_mul(k, G)
        a_bytes = encode_point(a_point)
        e_bytes = compute_challenge(a_bytes, message, pub)
        if not is_ergoscript_positive_be32(e_bytes):
            continue
        e = int.from_bytes(e_bytes, "big")
        if e == 0 or e >= N:
            continue
        z = (k + e * s) % N
        if z == 0:
            continue
        z_bytes = z.to_bytes(32, "big")
        if not is_ergoscript_positive_be32(z_bytes):
            continue
        return a_bytes + z_bytes
    raise CryptoError("failed to derive ErgoScript-compatible Schnorr nonce")


def schnorr_verify(signature: bytes, message: bytes, pubkey: bytes) -> bool:
    """Verify 65-byte ErgoScript-compatible Schnorr signature (returns False on any format/math violation)."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 65:
        return False
    a_bytes = bytes(signature[0:33])
    z_bytes = bytes(signature[33:65])
    if not is_ergoscript_positive_be32(z_bytes):
        return False
    z = int.from_bytes(z_bytes, "big")
    if not (1 <= z < N):
        return False
    try:
        x_point = decode_point(pubkey)
        a_point = decode_point(a_bytes)
    except CryptoError:
        return False
    e_bytes = compute_challenge(a_bytes, message, bytes(pubkey))
    if not is_ergoscript_positive_be32(e_bytes):
        return False
    e = int.from_bytes(e_bytes, "big")
    if e == 0 or e >= N:
        return False
    lhs = _point_mul(z, G)
    rhs = _point_add(a_point, _point_mul(e, x_point))
    if lhs is None or rhs is None:
        return False
    return hmac.compare_digest(encode_point(lhs), encode_point(rhs))


def basis_debt_key(owner_pubkey: bytes, receiver_pubkey: bytes, token_id: bytes | None = None) -> bytes:
    """Upstream Basis debtKey: BLAKE2b256(owner33 || receiver33 [|| tokenId32])."""
    validate_pubkey(owner_pubkey)
    validate_pubkey(receiver_pubkey)
    if token_id is None:
        return blake2b256(owner_pubkey + receiver_pubkey)
    if len(token_id) != 32:
        raise ValueError("token_id must be 32 bytes")
    return blake2b256(owner_pubkey + receiver_pubkey + token_id)


def basis_signing_message(
    owner_pubkey: bytes,
    receiver_pubkey: bytes,
    total_debt: int,
    timestamp_ms: int,
    tracker_nft_id: bytes,
    token_id: bytes | None = None,
) -> bytes:
    """Upstream Basis 80-byte signing message: debtKey(32) || totalDebt(8B BE) || timestamp(8B BE) || trackerNftId(32)."""
    if len(tracker_nft_id) != 32:
        raise ValueError("tracker_nft_id must be 32 bytes")
    if total_debt < 0 or total_debt >= (1 << 63):
        raise ValueError("total_debt out of Ergo Long range")
    if timestamp_ms < 0 or timestamp_ms >= (1 << 63):
        raise ValueError("timestamp_ms out of Ergo Long range")
    dkey = basis_debt_key(owner_pubkey, receiver_pubkey, token_id=token_id)
    return dkey + total_debt.to_bytes(8, "big") + timestamp_ms.to_bytes(8, "big") + tracker_nft_id
