"""Two-of-three FaFROST threshold signatures for Valun receipts and native Ergo Sigma leaves.

Upgrades standard 2-round FROST with:
  1. 2-Round Commit-Reveal Feldman + ECDH Blinding DKG (`FaFrostDealer` / 229 B openings
     deriving threshold signing shares s_i AND symmetric ECDH pairwise blinding keys
     k_{i,j} = k_{j,i} across {1: GCP_INTEL_TDX, 2: GCP_AMD_SEV_SNP, 3: AWS_NITRO}, with
     full backward compatibility for legacy 131 B Feldman DKG openings).
  2. Round-2 Pairwise Share Masking (+/- mu_{a,b}(sid)) eliminating unblinded partial
     signature bias under adaptive mid-round f = 1 enclave corruption while canceling
     algebraically mod N to emit 100% standard single-party wire proofs (64 B BIP-340
     Schnorr, 65 B Valun Receipt Schnorr, 56 B Ergo ProveDlog, 88 B Ergo CAND & shifted
     CAND adaptor pre-signature, 2200+ B Ergo V20 issue24) at 0 B L1 overhead.
  3. 2-Round Post-Failure Identifiable Abort (IA): runs ONLY when aggregate verification
     fails. Uses zero-knowledge Chaum-Pedersen DLEQ proofs (`IAMaskOpening`) over DKG
     blinding keys (U_a, U_b) + pair-and-statement-bound enclave response signatures
     (`AuthenticatedShare`) to emit a self-verifying `TraitorFraudCertificate` with
     100% traitor attribution and 0% false-positive honest ejection.
  4. Hardened per-`domain_id` SQLite WAL `NonceJournal` (V100-FINAL-HIGH-01), strict
     same-signer `verify_replay_fraud_proof`, RFC 9591 / BIP-340 hedged nonces,
     4-bit comb Jacobian acceleration, and strict role separation (`ROLE_HOT = 0x01`,
     `ROLE_RECEIPT = 0x02`, `ROLE_WARRANT = 0x03`).

Pure Python 3 stdlib only (zero third-party runtime dependencies).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from enum import StrEnum
from itertools import combinations, count
from os import PathLike
from threading import RLock
from time import time_ns
from typing import Never, Protocol, Self

from . import ergo_sigma_prover as sigma
from .cbor import blake2b256 as H
from .monetary_equilibrium import DEFAULT_MIN_BILL_FACE_NANOERG
from .schnorr import (
    CryptoError,
    G,
    N,
    P,
    Point,
    _nonce_aux_rand,
    compute_challenge,
    hedged_nonce_scalar,
    is_ergoscript_positive_be32,
)
from .schnorr import _point_add as add
from .schnorr import decode_point as decode
from .schnorr import encode_point as encode
from .zk_privacy import H_POINT, _point_sub
from .zk_range_and_clearing import (
    JacPoint,
    _fast_mul_g_jac,
    _from_jac,
    _j_add,
    _j_add_mixed,
    _j_mul,
    _j_shamir,
    _jac_eq,
)

DOMAINS = {1: "GCP_INTEL_TDX", 2: "GCP_AMD_SEV_SNP", 3: "AWS_NITRO"}
IDS = (1, 2, 3)
ROLE_HOT = 0x01
ROLE_RECEIPT = 0x02
ROLE_WARRANT = 0x03
MAX_PENDING_SESSIONS = 4
MAX_RECENT_IA_SESSIONS = 64
_PROFILES = (b"receipt", b"bip340", b"dlog", b"cand", b"issue24", b"warrant")
_ATTEMPTS = count()
UNIT = 100_000
MAX_VALUE = ((1 << 24) - 1) * UNIT
_HIGH = (1 << 23) - 1
_LIMIT = 1 << 255
Pair = tuple[int, int]


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


_BIP340_CHALLENGE_TAG_PREFIX = _sha256(b"BIP0340/challenge") * 2


def bip340_tagged_challenge(r_x32: bytes, pub_x32: bytes, msg32: bytes) -> int:
    return int.from_bytes(_sha256(_BIP340_CHALLENGE_TAG_PREFIX + r_x32 + pub_x32 + msg32), "big") % N


def _check(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def _fixed(b: bytes, n: int = 32) -> bytes:
    _check(type(b) is bytes and len(b) == n, f"expected {n} bytes")
    return b


def _be(x: int, n: int = 32) -> bytes:
    _check(type(x) is int and 0 <= x < 1 << (8 * n), "unsigned integer out of range")
    return x.to_bytes(n, "big")


def _num(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _id(i: int) -> bytes:
    _check(type(i) is int and i in IDS, "unknown domain")
    return _be(i, 1)


def _frame(b: bytes) -> bytes:
    _check(type(b) is bytes, "immutable bytes required")
    return _be(len(b), 4) + b


def _scalar() -> int:
    return 1 + (secrets.randbelow(N - 1) % (N - 1))


def _point_neg(p: Point) -> Point:
    if p is None:
        return None
    return (p[0], (-p[1]) % P)


def _lift_x_even(x_bytes32: bytes) -> tuple[int, int]:
    return decode(b"\x02" + _fixed(x_bytes32, 32))


def _mul(k: int, point: Point = G) -> Point:
    return _from_jac(_fast_mul_g_jac(k) if point == G else _j_mul(k, point))


def _pub(k: int) -> bytes:
    _check(type(k) is int and 0 < k < N, "invalid secret scalar")
    return encode(_mul(k))


def _sum(points: Iterable[Point]) -> Point:
    acc: JacPoint = None
    for pt in points:
        if pt is not None:
            acc = _j_add_mixed(acc, pt)
    return _from_jac(acc)


def schnorr_sign(
    message: bytes, secret_key: bytes, pubkey: bytes | None = None, *, aux_rand: bytes | None = None
) -> bytes:
    """Fast 4-bit comb Jacobian 65-byte ErgoScript/Basis Schnorr signature (A33 || z32)."""
    if len(secret_key) != 32:
        raise CryptoError("secret_key must be 32 bytes")
    s = _num(secret_key)
    if not (1 <= s < N):
        raise CryptoError("secret scalar out of range")
    derived_pub = _pub(s)
    if pubkey is not None and pubkey != derived_pub:
        raise CryptoError("pubkey does not match secret_key")
    pub = derived_pub
    aux_rand = _nonce_aux_rand(aux_rand)
    msg = bytes(message)
    sk_be = s.to_bytes(32, "big")
    for counter in range(10_000):
        k = hedged_nonce_scalar(
            sk_be, pub, msg, domain=b"valun/schnorr/1", aux_rand=aux_rand, salt=counter.to_bytes(4, "big")
        )
        a_bytes = _pub(k)
        e_bytes = compute_challenge(a_bytes, msg, pub)
        if not is_ergoscript_positive_be32(e_bytes):
            continue
        e = _num(e_bytes)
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
    """Fast Jacobian-accelerated 65-byte ErgoScript/Basis Schnorr verifier."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 65:
        return False
    a_bytes = bytes(signature[:33])
    z_bytes = bytes(signature[33:65])
    if not is_ergoscript_positive_be32(z_bytes):
        return False
    z = _num(z_bytes)
    if z == 0 or z >= N:
        return False
    try:
        a_pt = decode(a_bytes)
        x_pt = decode(bytes(pubkey))
    except CryptoError:
        return False
    e_bytes = compute_challenge(a_bytes, bytes(message), bytes(pubkey))
    if not is_ergoscript_positive_be32(e_bytes):
        return False
    e = _num(e_bytes)
    if e == 0 or e >= N:
        return False
    lhs = _fast_mul_g_jac(z)
    rhs = _j_shamir(1, a_pt, e, x_pt)
    return _jac_eq(lhs, rhs)


def verify_bip340(pubkey_x32: bytes, msg32: bytes, sig64: bytes) -> bool:
    """Verify standard 64-byte BIP-340 x-only Schnorr signature."""
    try:
        _fixed(pubkey_x32, 32)
        _fixed(msg32, 32)
        _fixed(sig64, 64)
        r_x = _num(sig64[:32])
        s = _num(sig64[32:])
        if r_x >= P or s == 0 or s >= N:
            return False
        pub_pt = _lift_x_even(pubkey_x32)
        e = bip340_tagged_challenge(sig64[:32], pubkey_x32, msg32)
        r_pt = _from_jac(_j_add(_fast_mul_g_jac(s), _j_mul((-e) % N, pub_pt)))
        return r_pt is not None and (r_pt[1] & 1) == 0 and r_pt[0] == r_x
    except (CryptoError, ValueError, TypeError):
        return False


verify_schnorr64 = verify_bip340


# ---------------------------------------------------------------------------
# 2. 2-Round Commit-Reveal Feldman DKG + Pairwise Blinding Keys k_{i,j}
# ---------------------------------------------------------------------------


def lagrange(pair: Pair) -> dict[int, int]:
    """Interpolation at zero in the scalar field."""
    i, j = pair
    _id(i)
    _id(j)
    _check(i < j, "expected two sorted distinct domains")
    return {i: j * pow(j - i, -1, N) % N, j: i * pow(i - j, -1, N) % N}


@dataclass(frozen=True)
class Domain:
    id: int
    identity_key: bytes
    evidence_digest: bytes
    channel_key: bytes

    def wire(self) -> bytes:
        cached = getattr(self, "_wire_cache", None)
        if cached is not None:
            return cached
        decode(_fixed(self.identity_key, 33))
        decode(_fixed(self.channel_key, 33))
        encoded = _id(self.id) + self.identity_key + _fixed(self.evidence_digest) + self.channel_key
        object.__setattr__(self, "_wire_cache", encoded)
        return encoded


@dataclass(frozen=True)
class DKGContext:
    network: bytes
    vault_nft: bytes
    policy_digest: bytes
    epoch: int
    role: int
    ceremony_nonce: bytes
    roster: tuple[Domain, ...]

    def __post_init__(self) -> None:
        roster = tuple(sorted(self.roster, key=lambda d: d.id))
        _check(tuple(d.id for d in roster) == IDS, "incomplete or duplicate roster")
        _check(self.role in (ROLE_HOT, ROLE_RECEIPT, ROLE_WARRANT), "unknown role")
        object.__setattr__(self, "roster", roster)
        self.wire()
        keys = {key[1:] for d in roster for key in (d.identity_key, d.channel_key)}
        _check(len(keys) == 6, "reused domain key")

    def wire(self) -> bytes:
        cached = getattr(self, "_wire_cache", None)
        if cached is not None:
            return cached
        encoded = (
            _fixed(self.network)
            + _fixed(self.vault_nft)
            + _fixed(self.policy_digest)
            + _be(self.epoch, 8)
            + _be(self.role, 1)
            + _fixed(self.ceremony_nonce)
            + b"".join(d.wire() for d in self.roster)
        )
        object.__setattr__(self, "_wire_cache", encoded)
        return encoded

    @property
    def digest(self) -> bytes:
        cached = getattr(self, "_digest_cache", None)
        if cached is not None:
            return cached
        digest = H(self.wire())
        object.__setattr__(self, "_digest_cache", digest)
        return digest

    def domain(self, i: int) -> Domain:
        _id(i)
        return self.roster[i - 1]


@dataclass(frozen=True)
class Group:
    context: DKGContext
    key: bytes
    verification_keys: tuple[bytes, ...]
    blinding_keys: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        public = decode(_fixed(self.key, 33))
        _check(
            type(self.verification_keys) is tuple
            and len(set(self.verification_keys)) == 3
            and len(self.verification_keys) == 3,
            "degenerate verification shares",
        )
        for pair in combinations(IDS, 2):
            weights = lagrange(pair)
            reconstructed = _sum(
                _mul(weights[i], decode(_fixed(self.verification_keys[i - 1], 33))) for i in pair
            )
            _check(reconstructed == public, "Lagrange reconstruction failed")
        if self.blinding_keys:
            _check(
                type(self.blinding_keys) is tuple
                and len(self.blinding_keys) == 3
                and len(set(self.blinding_keys)) == 3,
                "degenerate pairwise blinding keys",
            )
            for bk in self.blinding_keys:
                decode(_fixed(bk, 33))


def derive_pairwise_blinding_key(context_digest: bytes, i: int, j: int, shared_point33: bytes) -> bytes:
    """Derive symmetric 32-byte pairwise blinding key k_{i,j} == k_{j,i} from ECDH shared point."""
    _id(i)
    _id(j)
    _check(i != j, "self pairwise key forbidden")
    decode(_fixed(shared_point33, 33))
    lo, hi = (i, j) if i < j else (j, i)
    return H(b"FaF2/pair-key/1" + _fixed(context_digest) + _id(lo) + _id(hi) + shared_point33)


@dataclass(frozen=True)
class KeyShare:
    group: Group
    id: int
    secret: int = field(repr=False)
    blinding_secret: int | None = field(default=None, repr=False)
    pairwise_keys: Mapping[int, bytes] = field(default_factory=dict, repr=False)
    pairwise_points: Mapping[int, bytes] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        _id(self.id)
        _check(_pub(self.secret) == self.group.verification_keys[self.id - 1], "verification share")
        if self.blinding_secret is not None:
            _check(bool(self.group.blinding_keys), "missing group blinding keys")
            _check(_pub(self.blinding_secret) == self.group.blinding_keys[self.id - 1], "blinding share mismatch")
            expected_peers = {p for p in IDS if p != self.id}
            _check(set(self.pairwise_keys.keys()) == expected_peers, "incomplete pairwise keys")
            _check(set(self.pairwise_points.keys()) == expected_peers, "incomplete pairwise points")
            for p in expected_peers:
                expected_pt = encode(_mul(self.blinding_secret, decode(self.group.blinding_keys[p - 1])))
                _check(self.pairwise_points[p] == expected_pt, "invalid ECDH pairwise point")
                _check(
                    self.pairwise_keys[p]
                    == derive_pairwise_blinding_key(self.group.context.digest, self.id, p, expected_pt),
                    "invalid derived pairwise key",
                )


def _pok(ctx: bytes, dealer: int, points: bytes) -> int:
    return _num(H(b"F2/pok/" + ctx + _id(dealer) + points)) % N


def _blind_pok(ctx: bytes, dealer: int, points: bytes) -> int:
    return _num(H(b"FaF2/blind-pok/" + ctx + _id(dealer) + points)) % N


def opening_seal(ctx: bytes, dealer: int, opening: bytes) -> bytes:
    _check(type(opening) is bytes and len(opening) in (131, 229), "expected 229B (or legacy 131B) DKG opening")
    tag = b"FaF2/commit/" if len(opening) == 229 else b"F2/commit/"
    return H(tag + _fixed(ctx) + _id(dealer) + opening)


class Dealer:
    """2-round Commit-Reveal Feldman DKG dealer (supports 229 B FaFROST and legacy 131 B)."""

    def __init__(self, context: DKGContext, dealer: int, *, pairwise_blinding: bool = False):
        self.id = dealer
        self._ctx = context.digest
        self._pairwise_blinding = bool(pairwise_blinding)
        self._a, self._b = _scalar(), _scalar()
        a, b = _pub(self._a), _pub(self._b)
        r = hedged_nonce_scalar(
            _be(self._a), a, self._ctx + _id(dealer) + b, domain=b"valun/frost/dkg-pok/1"
        )
        points = a + b + _pub(r)
        c = _pok(self._ctx, dealer, points)
        _check(c != 0, "zero PoK challenge")
        base_opening = points + _be((r + c * self._a) % N)

        if self._pairwise_blinding:
            self._u: int | None = _scalar()
            u = _pub(self._u)
            ru = hedged_nonce_scalar(
                _be(self._u), u, self._ctx + _id(dealer) + a + b, domain=b"valun/fafrost/dkg-blind-pok/1"
            )
            blind_points = u + _pub(ru)
            cu = _blind_pok(self._ctx, dealer, points + blind_points)
            _check(cu != 0, "zero blinding PoK challenge")
            self._opening = base_opening + blind_points + _be((ru + cu * self._u) % N)
        else:
            self._u = None
            self._opening = base_opening
        self.seal = opening_seal(self._ctx, dealer, self._opening)

    def reveal(self, ceremony: Ceremony) -> bytes:
        ceremony.require_sealed(self.id, self._ctx, self.seal)
        return self._opening

    def evaluation(self, ceremony: Ceremony, recipient: int) -> bytes:
        """Private share evaluation. Blinding scalar u_j never leaves local domain j."""
        self.reveal(ceremony)
        _id(recipient)
        share_bytes = _be((self._a + recipient * self._b) % N)
        if self._u is not None and recipient == self.id:
            return share_bytes + _be(self._u)
        return share_bytes


class FaFrostDealer(Dealer):
    """2-round Commit-Reveal Feldman + Pairwise Blinding ECDH Dealer (229 B openings)."""

    def __init__(self, context: DKGContext, dealer: int):
        super().__init__(context, dealer, pairwise_blinding=True)


class DomainFault(ValueError):
    def __init__(self, domain: int, reason: str, certificate: TraitorFraudCertificate | None = None):
        self.domain = domain
        self.certificate = certificate
        super().__init__(f"domain {domain}: {reason}")


class Ceremony:
    """Common 2-round DKG broadcast transcript deriving threshold shares + pairwise k_{i,j}."""

    def __init__(self, context: DKGContext, quarantine: Callable[[int], None] | None = None):
        self.context = context
        self._ctx = context.digest
        self._seals: dict[int, bytes] = {}
        self._opened: dict[int, tuple[Point, Point]] = {}
        self._blinding_opened: dict[int, Point] = {}
        self._opening_len: int | None = None
        self._failed = False
        self._quarantine = quarantine
        self._lock = RLock()

    def _fault(self, j: int, reason: str) -> Never:
        self._failed = True
        if self._quarantine:
            self._quarantine(j)
        raise DomainFault(j, reason)

    def commit(self, j: int, seal: bytes) -> None:
        with self._lock:
            _id(j)
            _check(not self._failed, "aborted ceremony")
            if j in self._seals or type(seal) is not bytes or len(seal) != 32:
                self._fault(j, "duplicate or invalid seal")
            self._seals[j] = seal

    def require_sealed(self, j: int, ctx: bytes, seal: bytes) -> None:
        with self._lock:
            _check(not self._failed and len(self._seals) == 3, "round-1 barrier")
            _check(ctx == self._ctx and self._seals.get(j) == seal, "foreign ceremony")

    def open(self, j: int, opening: bytes) -> None:
        with self._lock:
            _id(j)
            _check(not self._failed and len(self._seals) == 3, "round-1 barrier")
            try:
                _check(
                    j not in self._opened
                    and type(opening) is bytes
                    and len(opening) in (131, 229)
                    and self._seals[j] == opening_seal(self._ctx, j, opening),
                    "opening does not match seal",
                )
                if self._opening_len is not None:
                    _check(len(opening) == self._opening_len, "inconsistent opening length")
                a, b, r = (decode(opening[k : k + 33]) for k in (0, 33, 66))
                c, z = _pok(self._ctx, j, opening[:99]), _num(opening[99:131])
                _check(c != 0 and z < N and _mul(z) == add(r, _mul(c, a)), "invalid PoK")
                if len(opening) == 229:
                    u, ru = decode(opening[131:164]), decode(opening[164:197])
                    cu = _blind_pok(self._ctx, j, opening[:99] + opening[131:197])
                    zu = _num(opening[197:229])
                    _check(cu != 0 and zu < N and _mul(zu) == add(ru, _mul(cu, u)), "invalid blinding PoK")
                    self._blinding_opened[j] = u
                if self._opening_len is None:
                    self._opening_len = len(opening)
                self._opened[j] = (a, b)
            except ValueError as exc:
                self._fault(j, str(exc))

    def receive(self, recipient: int, deliveries: Mapping[int, bytes]) -> KeyShare:
        """Verify all 3 Feldman shares and derive ECDH pairwise blinding keys k_{recipient, peer}."""
        with self._lock:
            _id(recipient)
            _check(
                not self._failed and len(self._opened) == 3 and set(deliveries) == set(IDS),
                "incomplete or aborted DKG",
            )
            secret = 0
            local_u: int | None = None
            has_blinding = len(self._blinding_opened) == 3
            for j in IDS:
                a, b = self._opened[j]
                try:
                    raw = deliveries[j]
                    if j == recipient and has_blinding:
                        _fixed(raw, 64)
                        s = _num(raw[:32])
                        u_cand = _num(raw[32:])
                        _check(
                            0 < u_cand < N and _mul(u_cand) == self._blinding_opened[recipient],
                            "invalid local blinding key",
                        )
                        local_u = u_cand
                    else:
                        s = _num(_fixed(raw, 32))
                    _check(s < N and _mul(s) == add(a, _mul(recipient, b)), "invalid Feldman share")
                except ValueError as exc:
                    self._fault(j, str(exc))
                secret = (secret + s) % N
            key = _sum(a for a, _ in self._opened.values())
            slope = _sum(b for _, b in self._opened.values())
            _check(key is not None and slope is not None, "degenerate polynomial")
            keys = tuple(encode(add(key, _mul(i, slope))) for i in IDS)
            if has_blinding:
                _check(local_u is not None, "missing local blinding scalar")
                b_keys = tuple(encode(self._blinding_opened[i]) for i in IDS)
                group = Group(self.context, encode(key), keys, b_keys)
                pw_pts: dict[int, bytes] = {}
                pw_keys: dict[int, bytes] = {}
                for p in IDS:
                    if p == recipient:
                        continue
                    pt_b = encode(_mul(local_u, self._blinding_opened[p]))
                    pw_pts[p] = pt_b
                    pw_keys[p] = derive_pairwise_blinding_key(self._ctx, recipient, p, pt_b)
                return KeyShare(group, recipient, secret, local_u, pw_keys, pw_pts)
            return KeyShare(Group(self.context, encode(key), keys), recipient, secret)


# ---------------------------------------------------------------------------
# 3. Proposals, Receipts, Per-Domain NonceJournal (V100-FINAL-HIGH-01) & Fraud Proofs
# ---------------------------------------------------------------------------

_V1 = "valun-tee-state-receipt/1"
_V2 = "valun-tee-state-receipt/2"


def _canonical(fields: dict[str, object]) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _hex(value: object, size: int) -> bytes:
    _check(type(value) is str and len(value) == 2 * size, "invalid hex length")
    return _fixed(bytes.fromhex(value), size)


@dataclass(frozen=True)
class ReceiptBinding:
    schema: str
    peer_pubkey_hex: str
    audience: str
    issued_at: int
    l1_vault_r8_hex: str | None = None
    l1_anchor_height: int | None = None
    l1_anchor_block_hash: str | None = None
    l1_anchor_verified: bool | None = None

    def __post_init__(self) -> None:
        _check(type(self.schema) is str and self.schema in (_V1, _V2), "receipt domain")
        decode(_hex(self.peer_pubkey_hex, 33))
        _check(type(self.audience) is str and bool(self.audience), "invalid audience")
        _check(type(self.issued_at) is int and self.issued_at > 0, "invalid timestamp")
        if self.schema == _V1:
            _check(
                all(
                    x is None
                    for x in (
                        self.l1_vault_r8_hex,
                        self.l1_anchor_height,
                        self.l1_anchor_block_hash,
                        self.l1_anchor_verified,
                    )
                ),
                "unexpected L1 fields",
            )
        else:
            _hex(self.l1_vault_r8_hex, 32)
            _hex(self.l1_anchor_block_hash, 32)
            _check(type(self.l1_anchor_height) is int and self.l1_anchor_height >= 0, "invalid height")
            _check(type(self.l1_anchor_verified) is bool, "invalid anchor flag")

    def fields(self) -> dict[str, object]:
        fields: dict[str, object] = dict(
            schema=self.schema,
            peer_pubkey_hex=self.peer_pubkey_hex,
            audience=self.audience,
            issued_at=self.issued_at,
        )
        if self.schema == _V2:
            fields.update(
                l1_vault_r8_hex=self.l1_vault_r8_hex,
                l1_anchor_height=self.l1_anchor_height,
                l1_anchor_block_hash=self.l1_anchor_block_hash,
                l1_anchor_verified=self.l1_anchor_verified,
            )
        return fields

    def wire(self) -> bytes:
        return _canonical(self.fields())


@dataclass(frozen=True)
class Proposal:
    network: bytes
    vault_nft: bytes
    epoch: int
    slot: int
    parent_box_id: bytes
    parent_root: bytes
    next_root: bytes
    policy_hash: bytes
    journal_hash: bytes
    unsigned_tx_hash: bytes
    receipt_binding: ReceiptBinding | None = None
    profile: bytes | None = None
    aux_digest: bytes | None = None

    def wire(self) -> bytes:
        body = (
            _fixed(self.network)
            + _fixed(self.vault_nft)
            + _be(self.epoch, 8)
            + _be(self.slot, 8)
            + _fixed(self.parent_box_id)
            + _fixed(self.parent_root, 33)
            + _fixed(self.next_root, 33)
            + _fixed(self.policy_hash)
            + _fixed(self.journal_hash)
            + _fixed(self.unsigned_tx_hash)
        )
        if self.receipt_binding is not None:
            _check(type(self.receipt_binding) is ReceiptBinding, "invalid receipt binding")
            body += b"R" + _frame(self.receipt_binding.wire())
        if self.profile is not None:
            _check(self.profile in _PROFILES, "unknown profile")
            body += b"P" + _frame(self.profile)
        if self.aux_digest is not None:
            body += b"A" + _fixed(self.aux_digest)
        return body

    def check_context(self, ctx: DKGContext) -> None:
        _check(
            (self.network, self.vault_nft, self.epoch, self.policy_hash)
            == (ctx.network, ctx.vault_nft, ctx.epoch, ctx.policy_digest),
            "foreign proposal",
        )
        self.wire()


@dataclass(frozen=True)
class ConfirmedSpend:
    proposal: Proposal
    successor_box_id: bytes


# Trusted adapter verifies L1 inclusion, finality and the full transition.
# Look up by network, vault NFT and parent box, never by the proposed winner.
L1Lookup = Callable[[bytes, bytes, bytes], ConfirmedSpend | None]


def _confirmed(p: Proposal, lookup: L1Lookup) -> ConfirmedSpend | None:
    spend = lookup(p.network, p.vault_nft, p.parent_box_id)
    if spend is not None:
        winner = spend.proposal
        winner.wire()
        _check(
            (winner.network, winner.vault_nft, winner.parent_box_id)
            == (p.network, p.vault_nft, p.parent_box_id),
            "wrong confirmed parent",
        )
        _check(_fixed(spend.successor_box_id) != p.parent_box_id, "unchanged parent")
    return spend


class ReceiptFinality(StrEnum):
    PROVISIONAL_UNTIL_L1 = "PROVISIONAL_UNTIL_L1"
    FINAL_3OF3_UNANIMOUS = "FINAL_3OF3_UNANIMOUS"
    FINAL_L1_CONFIRMED = "FINAL_L1_CONFIRMED"


@dataclass(frozen=True)
class Receipt:
    proposal: Proposal
    signature: bytes
    message: bytes | None = None
    finality: ReceiptFinality = field(default=ReceiptFinality.PROVISIONAL_UNTIL_L1, init=False)


def _receipt_message(p: Proposal, key: bytes) -> bytes:
    binding = p.receipt_binding
    if binding is None:
        return p.wire()
    fields = binding.fields()
    fields.update(
        caller_nonce_hex=H(p.wire()).hex(),
        ephemeral_pubkey_hex=key.hex(),
        state_root_hex=p.next_root.hex(),
    )
    if binding.schema == _V2:
        fields["l1_vault_nft_id"] = p.vault_nft.hex()
    return binding.schema.encode() + b":" + _canonical(fields)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    _check(len(fields) == len(pairs), "duplicate receipt field")
    return fields


def _invalid_number(number: str) -> Never:
    raise ValueError("invalid receipt number")


def _check_receipt_body(p: Proposal, key: bytes, message: bytes) -> None:
    _check(type(message) is bytes, "invalid receipt message")
    _check(p.profile in (None, b"receipt"), "wrong receipt profile")
    if p.receipt_binding is None:
        _check(message == p.wire(), "receipt envelope mismatch")
        return
    prefix, sep, raw = message.partition(b":")
    _check(sep and prefix == p.receipt_binding.schema.encode(), "receipt domain")
    expected = _receipt_message(p, key)
    _check(len(message) == len(expected), "receipt envelope mismatch")
    fields = json.loads(raw, object_pairs_hook=_unique_fields, parse_constant=_invalid_number)
    # Exact canonical bytes enforce the complete schema, including bool vs int.
    _check(type(fields) is dict and _canonical(fields) == raw and message == expected, "receipt envelope mismatch")


def verify_receipt_finality(
    receipt: Receipt,
    group: Group,
    *,
    acks: Mapping[int, bytes] | None = None,
    lookup: L1Lookup | None = None,
) -> ReceiptFinality:
    """Settlement/quota gate. Raise on provisional, superseded or invalid evidence.

    Identity acknowledgments cover the same bytes as the threshold signature.
    A known L1 winner takes precedence over acks.
    """
    p = receipt.proposal
    p.check_context(group.context)
    body = p.wire()
    message = body if receipt.message is None else receipt.message
    _check_receipt_body(p, group.key, message)
    _check(
        group.context.role == ROLE_RECEIPT and schnorr_verify(receipt.signature, message, group.key),
        "invalid receipt",
    )
    if lookup is not None:
        spend = _confirmed(p, lookup)
        if spend is not None:
            _check(spend.proposal == p, "SUPERSEDED")
            return ReceiptFinality.FINAL_L1_CONFIRMED
    if (
        acks is not None
        and set(acks) == set(IDS)
        and all(schnorr_verify(acks[d.id], message, d.identity_key) for d in group.context.roster)
    ):
        return ReceiptFinality.FINAL_3OF3_UNANIMOUS
    raise ValueError(ReceiptFinality.PROVISIONAL_UNTIL_L1.value)


@dataclass(frozen=True)
class Commitment:
    id: int
    hiding: bytes
    binding: bytes
    signature: bytes = b""

    def __post_init__(self) -> None:
        _id(self.id)
        decode(_fixed(self.hiding, 33))
        decode(_fixed(self.binding, 33))
        _check(self.hiding[1:] != self.binding[1:], "repeated nonce component")

    def row(self) -> bytes:
        return _id(self.id) + self.hiding + self.binding

    @property
    def nonce_id(self) -> bytes:
        return H(b"F2/id/" + self.row())


def _row_message(context_digest: bytes, sid: bytes, row: Commitment) -> bytes:
    return H(b"F2/row/" + _fixed(context_digest) + _fixed(sid) + row.row())


def _authenticated(group: Group, sid: bytes, row: Commitment, *, prior_context: bytes | None = None) -> bool:
    digest = group.context.digest if prior_context is None else prior_context
    return (
        type(row) is Commitment
        and type(row.signature) is bytes
        and len(row.signature) == 65
        and schnorr_verify(
            row.signature,
            _row_message(digest, sid, row),
            group.context.roster[row.id - 1].identity_key,
        )
    )


@dataclass(frozen=True)
class ReplayFraudProof:
    offender_id: int
    sid_a: bytes
    row_a: Commitment
    sid_b: bytes
    row_b: Commitment
    # A shared journal can hold a prior broadcast from a different role or epoch.
    # Both signatures must still verify under the current offender's identity.
    context_a: bytes | None = None


def verify_replay_fraud_proof(group: Group, proof: ReplayFraudProof) -> bool:
    if type(proof) is not ReplayFraudProof:
        return False
    try:
        _id(proof.offender_id)
        a, b = proof.row_a, proof.row_b
        return (
            type(a) is Commitment
            and type(b) is Commitment
            and a.id == b.id == proof.offender_id
            and (proof.sid_a != proof.sid_b or a.row() != b.row())
            and (
                a.nonce_id == b.nonce_id
                or bool({a.hiding[1:], a.binding[1:]} & {b.hiding[1:], b.binding[1:]})
            )
            and _authenticated(group, proof.sid_a, a, prior_context=proof.context_a)
            and _authenticated(group, proof.sid_b, b)
        )
    except (TypeError, ValueError, AttributeError):
        return False


class NonceReuse(ValueError):
    """An ID, component (either sign), or local session was already claimed."""

    def __init__(
        self,
        reason: str,
        proof: ReplayFraudProof | None = None,
        *,
        accuser_id: int | None = None,
        accusation_signature: bytes = b"",
    ):
        self.proof = proof
        self.accuser_id = accuser_id
        self.accusation_signature = accusation_signature
        super().__init__(reason)


class NonceJournal:
    """One independent database per domain. No secret material is stored.

    Reservation already excludes reuse forever, even for interrupted sessions.
    Only a committed PUBLISHED -> CONSUMED transition permits a response.
    All x-coordinate collision sets are scoped per `domain_id` (V100-FINAL-HIGH-01)
    so cross-domain reflection cannot trigger unproven honest-observer accusations.
    """

    def __init__(self, path: str | PathLike[str]):
        self._lock = RLock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30)
        try:
            mode = self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            _check(mode == "wal" or str(path) == ":memory:", "WAL unavailable")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS nonces(
                    id BLOB PRIMARY KEY, sid BLOB UNIQUE, state TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS consumed_x_coords(
                    domain_id INTEGER NOT NULL, x BLOB NOT NULL, PRIMARY KEY(domain_id, x));
                CREATE TABLE IF NOT EXISTS observed_signed(
                    id BLOB PRIMARY KEY, domain_id INTEGER NOT NULL, sid BLOB NOT NULL,
                    row BLOB NOT NULL, sig BLOB NOT NULL, hiding_x BLOB NOT NULL,
                    binding_x BLOB NOT NULL, context BLOB,
                    UNIQUE(domain_id, hiding_x), UNIQUE(domain_id, binding_x));
                CREATE TABLE IF NOT EXISTS heads(
                    vault BLOB PRIMARY KEY, parent BLOB NOT NULL, root BLOB NOT NULL,
                    slot BLOB NOT NULL, epoch BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS locks(
                    lock_key BLOB NOT NULL, body BLOB PRIMARY KEY, state TEXT NOT NULL);
                CREATE UNIQUE INDEX IF NOT EXISTS pending ON locks(lock_key) WHERE state='PENDING';
                CREATE TABLE IF NOT EXISTS confirmed(
                    vault BLOB, parent BLOB, body BLOB NOT NULL, successor BLOB NOT NULL,
                    PRIMARY KEY(vault, parent));
                """
            )
            # Existing pending locks with unknown profiles remain closed until L1 reconciliation.
            with self._transaction() as db:
                if "profile" not in {col[1] for col in db.execute("PRAGMA table_info(locks)")}:
                    db.execute("ALTER TABLE locks ADD COLUMN profile BLOB")
                if "domain_id" not in {col[1] for col in db.execute("PRAGMA table_info(observed_signed)")}:
                    prior_obs = db.execute(
                        "SELECT id,sid,row,sig,hiding_x,binding_x,context FROM observed_signed"
                    ).fetchall()
                    db.execute("DROP TABLE observed_signed")
                    db.execute(
                        """
                        CREATE TABLE observed_signed(
                            id BLOB PRIMARY KEY, domain_id INTEGER NOT NULL, sid BLOB NOT NULL,
                            row BLOB NOT NULL, sig BLOB NOT NULL, hiding_x BLOB NOT NULL,
                            binding_x BLOB NOT NULL, context BLOB,
                            UNIQUE(domain_id, hiding_x), UNIQUE(domain_id, binding_x))
                        """
                    )
                    db.executemany(
                        "INSERT INTO observed_signed VALUES(?,?,?,?,?,?,?,?)",
                        [
                            (nid, raw[0], sid, raw, sig, hx, bx, ctx)
                            for nid, sid, raw, sig, hx, bx, ctx in prior_obs
                        ],
                    )
                if "domain_id" not in {col[1] for col in db.execute("PRAGMA table_info(consumed_x_coords)")}:
                    prior_x = {r[0] for r in db.execute("SELECT x FROM consumed_x_coords")}
                    scoped = {
                        (dom, x)
                        for dom, hx, bx in db.execute(
                            "SELECT domain_id,hiding_x,binding_x FROM observed_signed"
                        )
                        for x in (hx, bx)
                    }
                    unmapped = [(0, x) for x in prior_x - {x for _, x in scoped}]
                    db.execute("DROP TABLE consumed_x_coords")
                    db.execute(
                        """
                        CREATE TABLE consumed_x_coords(
                            domain_id INTEGER NOT NULL, x BLOB NOT NULL, PRIMARY KEY(domain_id, x))
                        """
                    )
                    db.executemany(
                        "INSERT OR IGNORE INTO consumed_x_coords VALUES(?,?)", [*scoped, *unmapped]
                    )
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Connection, None, None]:
        with self._lock:
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @staticmethod
    def _record(db: sqlite3.Connection, sid: bytes, row: Commitment, context: bytes | None) -> None:
        db.execute(
            "INSERT INTO observed_signed VALUES(?,?,?,?,?,?,?,?)",
            (
                row.nonce_id,
                row.id,
                sid,
                row.row(),
                _fixed(row.signature, 65),
                row.hiding[1:],
                row.binding[1:],
                context,
            ),
        )

    @staticmethod
    def _collision(db: sqlite3.Connection, sid: bytes, row: Commitment) -> ReplayFraudProof | None:
        x, y = row.hiding[1:], row.binding[1:]
        matches = db.execute(
            """SELECT sid,row,sig,context FROM observed_signed
               WHERE domain_id=? AND (id=? OR hiding_x IN (?,?) OR binding_x IN (?,?))""",
            (row.id, row.nonce_id, x, y, x, y),
        )
        for prior_sid, raw, sig, context in matches:
            if raw[0] == row.id and (prior_sid != sid or raw != row.row()):
                prior = Commitment(row.id, raw[1:34], raw[34:], sig)
                return ReplayFraudProof(row.id, prior_sid, prior, sid, row, context)
        return None

    def _claim(
        self,
        row: Commitment,
        sid: bytes | None,
        *,
        peer_sid: bytes | None = None,
        context: bytes | None = None,
    ) -> None:
        try:
            with self._transaction() as db:
                db.execute(
                    "INSERT INTO nonces VALUES(?,?,?)",
                    (row.nonce_id, sid, "RESERVED" if sid is not None else "OBSERVED"),
                )
                db.executemany(
                    "INSERT INTO consumed_x_coords VALUES(?,?)",
                    [(row.id, row.hiding[1:]), (row.id, row.binding[1:])],
                )
                if peer_sid is not None:
                    self._record(db, peer_sid, row, context)
        except sqlite3.IntegrityError as exc:
            with self._lock:
                proof = self._collision(self._db, peer_sid, row) if peer_sid is not None else None
            raise NonceReuse("replayed nonce, coordinate or session", proof) from exc

    def observe(
        self,
        sid: bytes | Commitment,
        row: Commitment | None = None,
        *,
        context: bytes | None = None,
    ) -> None:
        """Phase 5 uses the one-argument form for local, unsigned rows only."""
        if row is None:
            _check(type(sid) is Commitment and sid.signature == b"", "missing peer session")
            self._claim(sid, None)
        else:
            self._claim(row, None, peer_sid=_fixed(sid), context=context)

    def reserve(self, sid: bytes, row: Commitment) -> None:
        self._claim(row, _fixed(sid))

    def _transition(
        self,
        sid: bytes,
        row: Commitment,
        old: str,
        new: str,
        proposal: Proposal | None = None,
        context: bytes | None = None,
    ) -> None:
        with self._transaction() as db:
            if proposal is not None:
                _check(self._status(db, proposal) == "PENDING", "inactive parent lock")
            changed = db.execute(
                "UPDATE nonces SET state=? WHERE id=? AND sid=? AND state=?",
                (new, row.nonce_id, _fixed(sid), old),
            )
            _check(changed.rowcount == 1, "invalid nonce transition")
            if new == "PUBLISHED" and row.signature:
                self._record(db, sid, row, context)

    def publish(self, sid: bytes, row: Commitment, *, context: bytes | None = None) -> None:
        self._transition(sid, row, "RESERVED", "PUBLISHED", context=context)

    def consume(self, sid: bytes, row: Commitment, proposal: Proposal) -> None:
        self._transition(sid, row, "PUBLISHED", "CONSUMED", proposal)

    def nonce_state(self, row: Commitment) -> str | None:
        with self._lock:
            result = self._db.execute("SELECT state FROM nonces WHERE id=?", (row.nonce_id,)).fetchone()
            return result[0] if result else None

    @property
    def consumed_x_coords(self) -> frozenset[bytes]:
        with self._lock:
            return frozenset(r[0] for r in self._db.execute("SELECT x FROM consumed_x_coords"))

    def initialize_parent(self, p: Proposal) -> None:
        """Bootstrap once from a trusted checkpoint. Never reset an existing head."""
        wire = p.wire()
        with self._transaction() as db:
            db.execute(
                "INSERT OR IGNORE INTO heads VALUES(?,?,?,?,?)",
                (wire[:64], p.parent_box_id, p.parent_root, wire[72:80], wire[64:72]),
            )
            self._require_head(db, p)

    @staticmethod
    def _require_head(db: sqlite3.Connection, p: Proposal) -> None:
        wire = p.wire()
        head = db.execute("SELECT parent,root,slot,epoch FROM heads WHERE vault=?", (wire[:64],)).fetchone()
        _check(
            head is not None
            and head[:3] == (p.parent_box_id, p.parent_root, wire[72:80])
            and head[3] <= wire[64:72],
            "stale or uninitialized parent",
        )

    @staticmethod
    def _status(db: sqlite3.Connection, p: Proposal) -> str | None:
        row = db.execute("SELECT state FROM locks WHERE body=?", (p.wire(),)).fetchone()
        return row[0] if row else None

    def lock_status(self, p: Proposal) -> str | None:
        with self._lock:
            return self._status(self._db, p)

    def lock_parent(self, p: Proposal, profile: bytes = b"cand") -> None:
        """The legacy shifted-CAND endpoint omits the profile argument."""
        wire = p.wire()
        _check(type(profile) is bytes and profile in _PROFILES and p.profile in (None, profile), "wrong profile")
        with self._transaction() as db:
            self._require_head(db, p)
            # Also prevent an epoch change from bypassing a pending sibling.
            pending = db.execute(
                "SELECT body,profile FROM locks WHERE substr(lock_key,1,64)=? AND state='PENDING'",
                (wire[:64],),
            ).fetchone()
            _check(pending is None or pending == (wire, profile), "conflicting sibling or profile")
            if pending is None:
                db.execute("INSERT INTO locks VALUES(?,?,'PENDING',?)", (wire[:112], wire, profile))

    def reconcile_l1_confirmed_parent(self, p: Proposal, lookup: L1Lookup) -> None:
        """Advance to the verified winner even if this replica signed a sibling."""
        spend = _confirmed(p, lookup)
        if spend is None:
            raise ValueError("unconfirmed parent")
        winner = spend.proposal
        wire = winner.wire()
        with self._transaction() as db:
            self._require_head(db, winner)
            db.execute(
                "INSERT INTO confirmed VALUES(?,?,?,?)",
                (wire[:64], winner.parent_box_id, wire, spend.successor_box_id),
            )
            db.execute(
                "UPDATE locks SET state='SUPERSEDED' WHERE substr(lock_key,1,64)=? AND state='PENDING'",
                (wire[:64],),
            )
            db.execute(
                """INSERT INTO locks(lock_key,body,state) VALUES(?,?,'CONFIRMED')
                   ON CONFLICT(body) DO UPDATE SET state='CONFIRMED'""",
                (wire[:112], wire),
            )
            db.execute(
                "UPDATE heads SET parent=?, root=?, slot=?, epoch=? WHERE vault=?",
                (spend.successor_box_id, winner.next_root, _be(winner.slot + 1, 8), wire[64:72], wire[:64]),
            )


# ---------------------------------------------------------------------------
# 4. V20 Shifted-24 Issuance, ProveDlog, CAND & Receipt Verifiers
# ---------------------------------------------------------------------------

_UNIT_POINT = _mul(UNIT, H_POINT)
_WEIGHTS = (_HIGH,) + tuple(1 << i for i in reversed(range(23)))


def shifted_digits(value: int) -> tuple[int, ...]:
    _check(type(value) is int and UNIT <= value <= MAX_VALUE and value % UNIT == 0, "invalid issuance value")
    n = value // UNIT - 1
    high = int(n >= _HIGH)
    low = n - high * _HIGH
    return (high,) + tuple((low >> i) & 1 for i in reversed(range(23)))


def _options(point: bytes) -> tuple[bytes, bytes]:
    return point, encode(_point_sub(decode(point), _UNIT_POINT))


@dataclass(frozen=True)
class IssueStatement:
    commitments: tuple[bytes, ...]
    digits: tuple[bytes, ...]
    reblind: bytes

    def validate(self) -> None:
        k = len(self.commitments)
        _check(type(self.commitments) is tuple and type(self.digits) is tuple, "mutable statement")
        _check(1 <= k <= 8 and len(self.digits) == 24 * k, "invalid digit count")
        offset = add(_UNIT_POINT, decode(_fixed(self.reblind, 33)))
        for j, commitment in enumerate(self.commitments):
            points = self.digits[24 * j : 24 * (j + 1)]
            total = _sum(_mul(w, decode(_fixed(p, 33))) for w, p in zip(_WEIGHTS, points, strict=True))
            _check(add(total, offset) == decode(_fixed(commitment, 33)), "range reconstruction")


@dataclass(frozen=True, repr=False)
class Issuance:
    statement: IssueStatement
    witnesses: tuple[tuple[int, int], ...]
    rho: int

    def validate(self) -> None:
        self.statement.validate()
        _check(_pub(self.rho) == self.statement.reblind, "wrong reblind witness")
        for point, (bit, mask) in zip(self.statement.digits, self.witnesses, strict=True):
            _check(type(bit) is int and bit in (0, 1) and _pub(mask) == _options(point)[bit], "wrong digit witness")

    @classmethod
    def prepare(
        cls,
        notes: Sequence[tuple[int, int]],
        *,
        min_face_nanoerg: int = DEFAULT_MIN_BILL_FACE_NANOERG,
        allow_below_equilibrium_floor: bool = False,
    ) -> Issuance:
        """Build public extension points before serializing the unsigned tx.

        Each input is (value, Pedersen mask). Publish digits in extension 3,
        the shared reblind point in 4 and the note commitments in output R6.

        Enforces Swarm B's anti-dust equilibrium floor (`>= 0.75 * V_max` =
        `1,258,291,200,000` nanoERG by default) fail-closed unless
        `allow_below_equilibrium_floor=True` is explicitly passed.
        """
        _check(type(allow_below_equilibrium_floor) is bool, "allow_below_equilibrium_floor must be a bool")
        _check(
            type(min_face_nanoerg) is int
            and UNIT <= min_face_nanoerg <= MAX_VALUE
            and min_face_nanoerg % UNIT == 0,
            "invalid min_face_nanoerg",
        )
        if not allow_below_equilibrium_floor:
            _check(
                min_face_nanoerg >= DEFAULT_MIN_BILL_FACE_NANOERG,
                f"min_face_nanoerg {min_face_nanoerg} is below Swarm B anti-dust equilibrium floor "
                f"{DEFAULT_MIN_BILL_FACE_NANOERG} (set allow_below_equilibrium_floor=True to override)",
            )
        _check(1 <= len(notes) <= 8, "batch size must be 1..8")
        rho = _scalar()
        commitments, digits, witnesses = [], [], []
        for value, mask in notes:
            bits = shifted_digits(value)
            if not allow_below_equilibrium_floor and value < min_face_nanoerg:
                raise ValueError(
                    f"bill face {value} nanoERG is below Swarm B anti-dust equilibrium floor "
                    f"{min_face_nanoerg} nanoERG (set allow_below_equilibrium_floor=True to override)"
                )
            _check(type(mask) is int and 0 < mask < N, "invalid mask")
            commitments.append(encode(add(_mul(value, H_POINT), _mul(mask))))
            masks = [_scalar() for _ in range(23)]
            masks.append((mask - rho - sum(w * r for w, r in zip(_WEIGHTS[:-1], masks))) % N)
            for bit, r in zip(bits, masks, strict=True):
                _check(r != 0, "degenerate digit mask")
                digits.append(encode(add(_mul(r), _UNIT_POINT if bit else None)))
                witnesses.append((bit, r))
        statement = IssueStatement(tuple(commitments), tuple(digits), _pub(rho))
        statement.validate()
        return cls(statement, tuple(witnesses), rho)


def _leaf(pk: bytes, commitment: Point) -> bytes:
    return sigma._fs_leaf(sigma._ergo_prop_prove_dlog(pk), encode(commitment))


def _recover(pk: bytes, e: int, z: int) -> bytes:
    _check(0 <= z < N, "noncanonical Sigma response")
    return _leaf(pk, _point_sub(_mul(z), _mul(e, decode(pk))))


def _and(nodes: Sequence[bytes]) -> bytes:
    tree = nodes[0]
    for other in nodes[1:]:
        tree = sigma._fs_cand([tree, other])
    return tree


def verify_issuance(statement: IssueStatement, hot: bytes, message: bytes, proof: bytes) -> bool:
    """Reconstruct public COR commitments and the left-associated VM tree."""
    try:
        if len(proof) != 88 + 2112 * len(statement.commitments):
            return False
        statement.validate()
        e = _num(proof[:24])
        nodes = []
        for i, point in enumerate(statement.digits):
            row = proof[24 + 88 * i : 24 + 88 * (i + 1)]
            left, right = _options(point)
            c = _num(row[:24])
            nodes.append(
                sigma._fs_cor(
                    [
                        _recover(left, c, _num(row[24:56])),
                        _recover(right, c ^ e, _num(row[56:])),
                    ]
                )
            )
        nodes.append(_recover(statement.reblind, e, _num(proof[-64:-32])))
        nodes.append(_recover(hot, e, _num(proof[-32:])))
        return e != 0 and H(_and(nodes) + message)[:24] == proof[:24]
    except (ValueError, TypeError, CryptoError):
        return False


def verify_dlog(hot: bytes, message: bytes, proof: bytes) -> bool:
    try:
        decode(_fixed(hot, 33))
        if type(proof) is not bytes or len(proof) != 56:
            return False
        e_bytes, z = proof[:24], _num(proof[24:])
        e = _num(e_bytes)
        if e == 0 or z >= N:
            return False
        node = _recover(hot, e, z)
        return hmac.compare_digest(H(node + message)[:24], e_bytes)
    except (ValueError, TypeError, CryptoError):
        return False


def verify_cand(first: bytes, hot: bytes, message: bytes, proof: bytes) -> bool:
    try:
        decode(_fixed(first, 33))
        decode(_fixed(hot, 33))
        if type(proof) is not bytes or len(proof) != 88:
            return False
        e_bytes = proof[:24]
        e = _num(e_bytes)
        z0, z1 = _num(proof[24:56]), _num(proof[56:])
        if e == 0 or z0 >= N or z1 >= N:
            return False
        tree = sigma._fs_cand([_recover(first, e, z0), _recover(hot, e, z1)])
        return hmac.compare_digest(H(tree + message)[:24], e_bytes)
    except (ValueError, TypeError, CryptoError):
        return False


def verify_receipt(key: bytes, message: bytes, proof: bytes) -> bool:
    return schnorr_verify(proof, message, key)


def verify_warrant(key: bytes, message: bytes, proof: bytes) -> bool:
    return schnorr_verify(proof, message, key)


@dataclass(repr=False)
class _Siblings:
    aux: bytes
    secret: int
    nonce: int
    branches: list[tuple[int, int, int, int, int]]

    @classmethod
    def prepare(cls, witness: int | Issuance, message: bytes, salt: bytes) -> _Siblings:
        def derive(x: int, pk: bytes, label: bytes) -> int:
            return hedged_nonce_scalar(
                _be(x), pk, message, domain=b"valun/frost/sibling/1", salt=salt + label
            )

        nodes, branches = [], []
        if isinstance(witness, Issuance):
            secret = witness.rho
            salt += H(b"issue24" + b"".join(witness.statement.digits) + witness.statement.reblind)
            digits = zip(witness.statement.digits, witness.witnesses, strict=True)
            for index, (point, (bit, r)) in enumerate(digits):
                options = _options(point)
                position = _be(index, 2) + _be(bit, 1)
                k = derive(r, options[bit], position + b"k")
                fake_e = derive(r, options[bit], position + b"e") % (1 << 192)
                fake_z = derive(r, options[bit], position + b"z")
                leaves = [b"", b""]
                leaves[bit] = _leaf(options[bit], _mul(k))
                leaves[1 - bit] = _recover(options[1 - bit], fake_e, fake_z)
                nodes.append(sigma._fs_cor(leaves))
                branches.append((bit, r, k, fake_e, fake_z))
        else:
            secret = witness
            salt += H(b"cand")
        nonce = derive(secret, _pub(secret), b"tail")
        nodes.append(_leaf(_pub(secret), _mul(nonce)))
        return cls(_and(nodes), secret, nonce, branches)

    def responses(self, e: int) -> bytes:
        out = bytearray()
        for bit, r, k, fake_e, fake_z in self.branches:
            real_e = e ^ fake_e
            real_z = (k + real_e * r) % N
            if bit:
                out.extend(_be(fake_e, 24) + _be(fake_z) + _be(real_z))
            else:
                out.extend(_be(real_e, 24) + _be(real_z) + _be(fake_z))
        return bytes(out) + _be((self.nonce + e * self.secret) % N)


# ---------------------------------------------------------------------------
# 5. FaFROST Sessions, Pairwise Share Masking & 2-Round Identifiable Abort
# ---------------------------------------------------------------------------

Rows = tuple[Commitment, Commitment]


def binding_factors(
    profile: bytes, sid: bytes, key: bytes, message: bytes, aux: bytes, rows: Rows
) -> dict[int, int]:
    _check(profile in _PROFILES, "unknown profile")
    decode(_fixed(key, 33))
    a, b = rows
    lagrange((a.id, b.id))
    packet = (
        b"F2/rho/"
        + _frame(profile)
        + _fixed(sid)
        + key
        + _frame(message)
        + _frame(aux)
        + a.row()
        + b.row()
    )
    return {i: _num(H(packet + _id(i))) % N for i in (a.id, b.id)}


def pairwise_mask_scalar(pairwise_key: bytes, sid: bytes, challenge: int, rows: Rows) -> int:
    """Derive nonzero session-bound pairwise blinding scalar mu_{a,b}(sid) in [1, N-1]."""
    a, b = rows
    lagrange((a.id, b.id))
    digest = H(
        b"FaF2/mask/1"
        + _fixed(pairwise_key, 32)
        + _fixed(sid, 32)
        + _be(challenge, 32)
        + a.row()
        + b.row()
    )
    return _num(digest) % (N - 1) + 1


_SHIFTED_CAND = b"valun/v100/shifted-cand/"
_AND = sigma._fs_cand([b"", b""])
_OR = sigma._fs_cor([b"", b""])
_LEAF_SIZE = 77  # 3-byte header, 39-byte proposition, 2-byte length, 33-byte R


def _parse_leaf(node: bytes) -> bytes:
    _fixed(node, _LEAF_SIZE)
    pk = node[7:40]
    _check(_leaf(pk, decode(node[-33:])) == node, "invalid DLog leaf")
    return pk


def _validate_aux(profile: bytes, aux: bytes) -> None:
    if profile == b"cand":
        if aux.startswith(_SHIFTED_CAND):
            points = _fixed(aux[len(_SHIFTED_CAND) :], 99)
            for pos in range(0, 99, 33):
                decode(points[pos : pos + 33])
        else:
            _parse_leaf(aux)
    elif profile == b"issue24":
        # Left association puts all binary AND headers before the first OR.
        stride = len(_AND) + len(_OR) + 2 * _LEAF_SIZE
        size, remainder = divmod(len(aux) - _LEAF_SIZE, stride)
        _check(remainder == 0 and 24 <= size <= 192 and size % 24 == 0, "invalid issuance tree size")
        _check(aux.startswith(_AND * size), "invalid issuance conjunction")
        pos = len(_AND) * size
        for _ in range(size):
            _check(aux.startswith(_OR, pos), "invalid digit disjunction")
            pos += len(_OR)
            left = _parse_leaf(aux[pos : pos + _LEAF_SIZE])
            pos += _LEAF_SIZE
            right = _parse_leaf(aux[pos : pos + _LEAF_SIZE])
            pos += _LEAF_SIZE
            _check((left, right) == _options(left), "invalid digit options")
        _parse_leaf(aux[pos:])
    else:
        _check(aux == b"", "unexpected sibling tree")


@dataclass(frozen=True)
class Request:
    proposal: Proposal
    profile: bytes
    message: bytes
    aux: bytes
    salt: bytes
    pair: Pair

    def sid(self, group: Group) -> bytes:
        return H(b"F2/session/" + group.context.digest + _frame(self.proposal.wire()) + _fixed(self.salt))

    def validate(self, group: Group) -> None:
        p = self.proposal
        p.check_context(group.context)
        _check(type(self.pair) is tuple, "mutable signer pair")
        lagrange(self.pair)
        _check(
            type(self.message) is bytes and type(self.aux) is bytes and type(self.profile) is bytes,
            "mutable packet",
        )
        _fixed(self.salt)
        _check(self.profile in _PROFILES, "unknown profile")
        _check(p.profile in (None, self.profile), "wrong profile")
        _validate_aux(self.profile, self.aux)
        _check(p.aux_digest is None or p.aux_digest == H(self.aux), "wrong aux digest")
        if self.profile == b"receipt":
            _check(group.context.role == ROLE_RECEIPT, "wrong role")
            _check_receipt_body(p, group.key, self.message)
        elif self.profile == b"warrant":
            _check(group.context.role == ROLE_WARRANT, "wrong role")
            _check(H(self.message) == p.unsigned_tx_hash, "unsigned transaction mismatch")
        elif self.profile == b"bip340":
            _check(group.context.role == ROLE_HOT, "wrong role")
            _fixed(self.message, 32)
            _check(H(self.message) == p.unsigned_tx_hash, "unsigned transaction mismatch")
        else:
            _check(group.context.role == ROLE_HOT, "wrong role")
            _check(H(self.message) == p.unsigned_tx_hash, "unsigned transaction mismatch")


class DegenerateNonceError(ValueError):
    """Discard this round and retry with fresh commitments."""


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass(frozen=True)
class Session:
    group: Group
    request: Request
    rows: Rows
    factors: tuple[int, ...] = field(init=False)
    nonces: tuple[Point, ...] = field(init=False)
    aggregate: bytes = field(init=False)
    challenge: int = field(init=False)
    nonce_parity: int = field(init=False)
    key_parity: int = field(init=False)

    def __post_init__(self) -> None:
        req, key = self.request, self.group.key
        req.validate(self.group)
        _check(type(self.rows) is tuple, "mutable rows")
        _check(tuple(r.id for r in self.rows) == req.pair, "unexpected signer")
        rho = binding_factors(req.profile, req.sid(self.group), key, req.message, req.aux, self.rows)
        nonces = tuple(add(decode(r.hiding), _mul(rho[r.id], decode(r.binding))) for r in self.rows)
        agg_point = _sum(nonces)
        if not all(rho.values()) or not all(nonces) or agg_point is None:
            raise DegenerateNonceError("degenerate nonce")
        aggregate = encode(agg_point)
        nonce_parity = 1
        key_parity = 1
        if req.profile in (b"receipt", b"warrant"):
            challenge_int = _num(compute_challenge(aggregate, req.message, key))
        elif req.profile == b"bip340":
            pub_pt = decode(key)
            nonce_parity = -1 if (agg_point[1] & 1) else 1
            key_parity = -1 if (pub_pt[1] & 1) else 1
            challenge_int = bip340_tagged_challenge(aggregate[1:], key[1:], req.message)
        elif req.profile == b"cand" and req.aux.startswith(_SHIFTED_CAND):
            pts = _fixed(req.aux[len(_SHIFTED_CAND) :], 99)
            shift_pt = decode(pts[:33])
            sibling_pk = pts[33:66]
            _check(sibling_pk != key, "duplicate CAND keys")
            sibling_nonce = decode(pts[66:99])
            shifted = add(agg_point, shift_pt)
            if shifted is None:
                raise DegenerateNonceError("degenerate shifted CAND nonce")
            tree = sigma._fs_cand([_leaf(key, shifted), _leaf(sibling_pk, sibling_nonce)])
            challenge_int = _num(H(tree + req.message)[:24])
        else:
            tree = _leaf(key, agg_point)
            if req.aux:
                tree = sigma._fs_cand([req.aux, tree])
            challenge_int = _num(H(tree + req.message)[:24])
        object.__setattr__(self, "factors", tuple(rho.values()))
        object.__setattr__(self, "nonces", nonces)
        object.__setattr__(self, "aggregate", aggregate)
        object.__setattr__(self, "challenge", challenge_int)
        object.__setattr__(self, "nonce_parity", nonce_parity)
        object.__setattr__(self, "key_parity", key_parity)

    def expected_unmasked_point(self, i: int) -> Point:
        pair = self.request.pair
        _check(i in pair, "signer not in active pair")
        r_i = self.nonces[pair.index(i)]
        if self.nonce_parity == -1:
            r_i = _point_neg(r_i)
        y_i = decode(self.group.verification_keys[i - 1])
        weight = (self.challenge * self.key_parity * lagrange(pair)[i]) % N
        return add(r_i, _mul(weight, y_i))

    def expected_masked_point(self, i: int, mu: int) -> Point:
        pair = self.request.pair
        base = self.expected_unmasked_point(i)
        mask_scalar = mu % N if i == pair[0] else (-mu) % N
        return add(base, _mul(mask_scalar))

    def verify_partial(self, i: int, z: int) -> bool:
        """Unmasked FROST partial equation check (intentionally False for pairwise-masked shares!)."""
        pair = self.request.pair
        if type(i) is not int or not _is_int(z) or i not in pair or not 0 <= int(z) < N:
            return False
        return _mul(int(z)) == self.expected_unmasked_point(i)

    def verify_aggregate_scalar(self, total: int) -> bool:
        if not _is_int(total) or not (0 < int(total) < N):
            return False
        total_int = int(total)
        if self.request.profile in (b"receipt", b"warrant") and total_int >= _LIMIT:
            return False
        agg_pt = decode(self.aggregate)
        pub_pt = decode(self.group.key)
        if self.nonce_parity == -1:
            agg_pt = _point_neg(agg_pt)  # type: ignore[assignment]
        if self.key_parity == -1:
            pub_pt = _point_neg(pub_pt)  # type: ignore[assignment]
        rhs = _from_jac(_j_add_mixed(_j_mul(self.challenge % N, pub_pt), agg_pt))
        return _mul(total_int) == rhs


class AuthenticatedShare(int):
    """Round-2 scalar carrying pair-and-statement-bound enclave identity signature."""

    signer_id: int
    sid: bytes
    signature: bytes

    def __new__(cls, value: int, *, signer_id: int = 0, sid: bytes = b"", signature: bytes = b"") -> Self:
        obj = super().__new__(cls, int(value))
        obj.signer_id = signer_id
        obj.sid = sid
        obj.signature = signature
        return obj


def _resp_message(
    context_digest: bytes,
    sid: bytes,
    pair: Pair,
    profile: bytes,
    aux: bytes,
    signer_id: int,
    share_value: int,
) -> bytes:
    """Pair-bound & statement-bound Round-2 response digest (prevents Coordinator pair-switching frame-ups)."""
    return H(
        b"FaF2/resp/2"
        + _fixed(context_digest)
        + _fixed(sid)
        + _id(pair[0])
        + _id(pair[1])
        + _frame(profile)
        + H(aux)
        + _id(signer_id)
        + _be(share_value % N, 32)
    )


def verify_share_signature(
    group: Group, request: Request, signer_id: int, share_value: int, signature: bytes
) -> bool:
    try:
        _id(signer_id)
        if signer_id not in request.pair:
            return False
        if not _is_int(share_value) or not (0 <= int(share_value) < N):
            return False
        if type(signature) is not bytes or len(signature) != 65:
            return False
        sid = request.sid(group)
        msg = _resp_message(
            group.context.digest, sid, request.pair, request.profile, request.aux, signer_id, int(share_value)
        )
        return schnorr_verify(signature, msg, group.context.roster[signer_id - 1].identity_key)
    except (ValueError, TypeError, CryptoError):
        return False


# ---------------------------------------------------------------------------
# 6. 2-Round Post-Failure Identifiable Abort (IA) & TraitorFraudCertificate
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IAChallenge:
    sid: bytes
    request: Request
    rows: Rows
    share_a: int
    sig_a: bytes
    share_b: int
    sig_b: bytes


@dataclass(frozen=True)
class IASeal:
    """IA Round 1 commitment binding an enclave's Chaum-Pedersen DLEQ mask opening."""

    opener_id: int
    sid: bytes
    seal: bytes
    signature: bytes


@dataclass(frozen=True)
class IAMaskOpening:
    """IA Round 2 zero-knowledge Chaum-Pedersen DLEQ opening proving K_{a,b} = u_i * U_peer."""

    opener_id: int
    peer_id: int
    sid: bytes
    shared_point: bytes
    dleq_t1: bytes
    dleq_t2: bytes
    dleq_s: int
    signature: bytes = b""

    def body(self) -> bytes:
        return (
            _id(self.opener_id)
            + _id(self.peer_id)
            + _fixed(self.sid)
            + _fixed(self.shared_point, 33)
            + _fixed(self.dleq_t1, 33)
            + _fixed(self.dleq_t2, 33)
            + _be(self.dleq_s, 32)
        )


def _ia_seal_message(context_digest: bytes, sid: bytes, opener_id: int, seal32: bytes) -> bytes:
    return H(b"FaF2/ia-seal-sig/1" + _fixed(context_digest) + _fixed(sid) + _id(opener_id) + _fixed(seal32))


def _ia_seal_hash(sid: bytes, opening_body: bytes) -> bytes:
    return H(b"FaF2/ia-seal/1" + _fixed(sid) + opening_body)


def _ia_dleq_challenge(
    context_digest: bytes,
    sid: bytes,
    opener_id: int,
    peer_id: int,
    u_opener33: bytes,
    u_peer33: bytes,
    shared_pt33: bytes,
    t1_33: bytes,
    t2_33: bytes,
) -> int:
    raw = H(
        b"FaF2/ia-dleq/1"
        + _fixed(context_digest)
        + _fixed(sid)
        + _id(opener_id)
        + _id(peer_id)
        + _fixed(u_opener33, 33)
        + _fixed(u_peer33, 33)
        + _fixed(shared_pt33, 33)
        + _fixed(t1_33, 33)
        + _fixed(t2_33, 33)
    )
    return _num(raw) % N


def _ia_opening_sig_message(context_digest: bytes, opening: IAMaskOpening) -> bytes:
    return H(b"FaF2/ia-open-sig/1" + _fixed(context_digest) + opening.body())


def verify_ia_seal(group: Group, seal_obj: IASeal) -> bool:
    if type(seal_obj) is not IASeal:
        return False
    try:
        _id(seal_obj.opener_id)
        msg = _ia_seal_message(group.context.digest, seal_obj.sid, seal_obj.opener_id, seal_obj.seal)
        return schnorr_verify(
            seal_obj.signature, msg, group.context.roster[seal_obj.opener_id - 1].identity_key
        )
    except (ValueError, TypeError, CryptoError):
        return False


def verify_ia_mask_opening(group: Group, opening: IAMaskOpening, *, expected_seal: bytes | None = None) -> bool:
    """Verify Chaum-Pedersen DLEQ proof log_G(U_opener) == log_{U_peer}(shared_point) + identity signature."""
    if type(opening) is not IAMaskOpening or not group.blinding_keys:
        return False
    try:
        i, p = opening.opener_id, opening.peer_id
        _id(i)
        _id(p)
        if i == p or not _is_int(opening.dleq_s) or not (0 < int(opening.dleq_s) < N):
            return False
        if expected_seal is not None and _ia_seal_hash(opening.sid, opening.body()) != expected_seal:
            return False
        if not schnorr_verify(
            opening.signature,
            _ia_opening_sig_message(group.context.digest, opening),
            group.context.roster[i - 1].identity_key,
        ):
            return False
        u_i_bytes = group.blinding_keys[i - 1]
        u_p_bytes = group.blinding_keys[p - 1]
        u_i = decode(u_i_bytes)
        u_p = decode(u_p_bytes)
        k_pt = decode(opening.shared_point)
        t1 = decode(opening.dleq_t1)
        t2 = decode(opening.dleq_t2)
        c = _ia_dleq_challenge(
            group.context.digest,
            opening.sid,
            i,
            p,
            u_i_bytes,
            u_p_bytes,
            opening.shared_point,
            opening.dleq_t1,
            opening.dleq_t2,
        )
        if c == 0:
            return False
        ok1 = _mul(opening.dleq_s) == add(t1, _mul(c, u_i))
        ok2 = _mul(opening.dleq_s, u_p) == add(t2, _mul(c, k_pt))
        return ok1 and ok2
    except (ValueError, TypeError, CryptoError):
        return False


class TraitorKind(StrEnum):
    BAD_MASKED_SHARE = "BAD_MASKED_SHARE"
    FORGED_PAIRWISE_MASK = "FORGED_PAIRWISE_MASK"
    NONCE_REPLAY_SPLICE = "NONCE_REPLAY_SPLICE"
    FALSE_ACCUSATION = "FALSE_ACCUSATION"
    INVALID_COMMITMENT = "INVALID_COMMITMENT"
    UNAUTHENTICATED_RESPONSE = "UNAUTHENTICATED_RESPONSE"
    SILENT_WITHHOLD = "SILENT_WITHHOLD"


def _accusation_message(context_digest: bytes, sid: bytes, accused_id: int, accused_row: Commitment) -> bytes:
    """Canonical digest signed by an accusing enclave's identity key for non-repudiable FALSE_ACCUSATION blame."""
    return H(
        b"FaF2/accuse/1"
        + _fixed(context_digest)
        + _fixed(sid)
        + _id(accused_id)
        + accused_row.row()
    )


@dataclass(frozen=True)
class TransportFault:
    """Local coordinator transport, timeout, or unauthenticated-wire telemetry.

    Unlike `TraitorFraudCertificate`, transport/liveness noise lacks a valid cryptographic
    signature under the accused domain's `identity_key` and never passes standalone public
    `verify_traitor_fraud_certificate`.
    """

    kind: TraitorKind
    domain_id: int
    sid: bytes
    request: Request
    reason: str
    stage: str = ""


@dataclass(frozen=True)
class TraitorFraudCertificate:
    """Self-verifying blame certificate pinning the exact Byzantine domain j."""

    kind: TraitorKind
    traitor_id: int
    sid: bytes
    request: Request
    rows: Rows | None = None
    offending_share: int | None = None
    offending_share_sig: bytes = b""
    peer_share: int | None = None
    peer_share_sig: bytes = b""
    mask_opening: IAMaskOpening | None = None
    forged_ia_opening: IAMaskOpening | None = None
    forged_ia_seal: IASeal | None = None
    replay_proof: ReplayFraudProof | None = None
    accused_id: int | None = None
    accused_row: Commitment | None = None
    accusation_signature: bytes = b""
    stage: str = ""


def verify_traitor_fraud_certificate(group: Group, cert: TraitorFraudCertificate) -> bool:
    """Publicly verify a TraitorFraudCertificate using ONLY public Group keys.

    Strictly requires a valid cryptographic signature under
    `group.context.domain(cert.traitor_id).identity_key` for EVERY accepted certificate.
    Unsigned transport/liveness faults (`SILENT_WITHHOLD`, `INVALID_COMMITMENT`,
    `UNAUTHENTICATED_RESPONSE`) and unsigned `FALSE_ACCUSATION` claims strictly return `False`.
    """
    if type(cert) is not TraitorFraudCertificate:
        return False
    try:
        _id(cert.traitor_id)
        cert.request.validate(group)
        sid = cert.request.sid(group)
        if cert.sid != sid:
            return False

        if cert.kind in (TraitorKind.BAD_MASKED_SHARE, TraitorKind.FORGED_PAIRWISE_MASK):
            if cert.rows is None or cert.mask_opening is None or cert.offending_share is None:
                return False
            if cert.traitor_id not in cert.request.pair:
                return False
            a, b = cert.rows
            if (a.id, b.id) != cert.request.pair:
                return False
            if not (_authenticated(group, sid, a) and _authenticated(group, sid, b)):
                return False
            if not verify_share_signature(
                group, cert.request, cert.traitor_id, cert.offending_share, cert.offending_share_sig
            ):
                return False
            opening = cert.mask_opening
            if opening.sid != sid or {opening.opener_id, opening.peer_id} != set(cert.request.pair):
                return False
            if not verify_ia_mask_opening(group, opening):
                return False
            session = Session(group, cert.request, cert.rows)
            pw_key = derive_pairwise_blinding_key(
                group.context.digest, a.id, b.id, opening.shared_point
            )
            mu = pairwise_mask_scalar(pw_key, sid, session.challenge, cert.rows)
            expected_pt = session.expected_masked_point(cert.traitor_id, mu)
            if _mul(cert.offending_share) == expected_pt:
                return False
            peer_id = b.id if cert.traitor_id == a.id else a.id
            if cert.peer_share is not None and cert.peer_share_sig:
                if not verify_share_signature(group, cert.request, peer_id, cert.peer_share, cert.peer_share_sig):
                    return False
                if _mul(cert.peer_share) != session.expected_masked_point(peer_id, mu):
                    return False
            return True

        if cert.kind == TraitorKind.NONCE_REPLAY_SPLICE:
            return (
                cert.replay_proof is not None
                and cert.replay_proof.offender_id == cert.traitor_id
                and verify_replay_fraud_proof(group, cert.replay_proof)
            )

        if cert.kind == TraitorKind.FALSE_ACCUSATION:
            if cert.accused_id is None or cert.accused_row is None:
                return False
            _id(cert.accused_id)
            if cert.accused_id == cert.traitor_id or cert.accused_id not in cert.request.pair:
                return False
            if cert.accused_row.id != cert.accused_id or not _authenticated(group, sid, cert.accused_row):
                return False
            if type(cert.accusation_signature) is not bytes or len(cert.accusation_signature) != 65:
                return False
            acc_msg = _accusation_message(group.context.digest, sid, cert.accused_id, cert.accused_row)
            if not schnorr_verify(
                cert.accusation_signature,
                acc_msg,
                group.context.domain(cert.traitor_id).identity_key,
            ):
                return False
            if cert.stage == "observer_replay_claim":
                expected_observer = next((i for i in IDS if i not in cert.request.pair), None)
                if cert.traitor_id not in ({expected_observer, *(i for i in cert.request.pair if i != cert.accused_id)}):
                    return False
            if (
                cert.replay_proof is not None
                and cert.replay_proof.offender_id == cert.accused_id
                and verify_replay_fraud_proof(group, cert.replay_proof)
            ):
                return False
            return True

        if cert.kind in (
            TraitorKind.SILENT_WITHHOLD,
            TraitorKind.INVALID_COMMITMENT,
            TraitorKind.UNAUTHENTICATED_RESPONSE,
        ):
            # Unsigned / zero-key transport or wire noise can never pass standalone public verification.
            return False

        return False
    except (ValueError, TypeError, CryptoError):
        return False


# ---------------------------------------------------------------------------
# 7. Signer Endpoint (Pairwise Masking + 2-Round IA Responder) & Coordinator
# ---------------------------------------------------------------------------


class Endpoint(Protocol):
    """A local Signer or an authenticated, deadline-bounded RPC proxy."""

    @property
    def group(self) -> Group: ...
    @property
    def id(self) -> int: ...
    def commit(self, request: Request) -> Commitment: ...
    def observe(self, request: Request, row: Commitment) -> None: ...
    def respond(self, request: Request, rows: Rows) -> int | None: ...
    def abort(self, request: Request) -> None: ...


class Signer:
    def __init__(self, share: KeyShare, journal: NonceJournal, identity_secret: int | bytes):
        self.group, self.id = share.group, share.id
        identity = identity_secret if type(identity_secret) is int else _num(_fixed(identity_secret))
        _check(
            _pub(identity) == self.group.context.roster[self.id - 1].identity_key,
            "wrong identity secret",
        )
        self._identity_secret = _be(identity)
        self._secret = share.secret
        self._blinding_secret = share.blinding_secret
        self._pairwise_keys = dict(share.pairwise_keys)
        self._pairwise_points = dict(share.pairwise_points)
        self._journal = journal
        self._pending: dict[bytes, tuple[Request, Commitment, int, int]] = {}
        self._peers: dict[bytes, Commitment] = {}
        self._recent_sessions: dict[bytes, tuple[Request, Rows]] = {}
        self._ia_openings: dict[bytes, IAMaskOpening] = {}
        self._lock = RLock()

    def sign_commitment_row(self, sid: bytes, row: Commitment) -> Commitment:
        sig = schnorr_sign(_row_message(self.group.context.digest, sid, row), self._identity_secret)
        return replace(row, signature=sig)

    def sign_share_value(self, request: Request, value: int) -> AuthenticatedShare:
        v = int(value) % N
        sid = request.sid(self.group)
        sig = schnorr_sign(
            _resp_message(
                self.group.context.digest, sid, request.pair, request.profile, request.aux, self.id, v
            ),
            self._identity_secret,
        )
        return AuthenticatedShare(v, signer_id=self.id, sid=sid, signature=sig)

    def sign_ia_seal_bytes(self, sid: bytes, seal32: bytes) -> bytes:
        return schnorr_sign(
            _ia_seal_message(self.group.context.digest, sid, self.id, seal32), self._identity_secret
        )

    def sign_ia_opening(self, opening: IAMaskOpening) -> IAMaskOpening:
        sig = schnorr_sign(_ia_opening_sig_message(self.group.context.digest, opening), self._identity_secret)
        return replace(opening, signature=sig)

    def sign_accusation(self, sid: bytes, accused_row: Commitment) -> bytes:
        return schnorr_sign(
            _accusation_message(self.group.context.digest, sid, accused_row.id, accused_row),
            self._identity_secret,
        )

    def commit(self, request: Request) -> Commitment:
        request.validate(self.group)
        _check(self.id in request.pair, "wrong signer")
        sid = request.sid(self.group)
        with self._lock:
            _check(len(self._pending) < MAX_PENDING_SESSIONS, "pending session limit")
            self._journal.lock_parent(request.proposal, profile=request.profile)
            sk, pk = _be(self._secret), self.group.verification_keys[self.id - 1]
            salt = request.profile + request.salt
            d = hedged_nonce_scalar(sk, pk, sid, domain=b"valun/frost/d/1", salt=salt)
            b = hedged_nonce_scalar(sk, pk, sid, domain=b"valun/frost/b/1", salt=salt)
            row = self.sign_commitment_row(sid, Commitment(self.id, _pub(d), _pub(b)))
            _check(_authenticated(self.group, sid, row), "invalid local commitment signature")
            self._journal.reserve(sid, row)
            self._journal.publish(sid, row, context=self.group.context.digest)
            self._pending[sid] = (request, row, d, b)
        return row

    def observe(self, request: Request, row: Commitment) -> None:
        request.validate(self.group)
        sid = request.sid(self.group)
        _check(_authenticated(self.group, sid, row), "invalid commitment signature")
        _check(row.id != self.id and row.id in request.pair, "wrong peer")
        with self._lock:
            if self.id in request.pair:
                _check(
                    sid in self._pending and self._pending[sid][0] == request and sid not in self._peers,
                    "unexpected peer broadcast",
                )
            try:
                self._journal.observe(sid, row, context=self.group.context.digest)
            except NonceReuse as exc:
                acc_sig = self.sign_accusation(sid, row)
                raise NonceReuse(
                    str(exc),
                    exc.proof,
                    accuser_id=self.id,
                    accusation_signature=acc_sig,
                ) from exc
            if self.id in request.pair:
                self._peers[sid] = row

    def abort(self, request: Request) -> None:
        with self._lock:
            sid = request.sid(self.group)
            self._pending.pop(sid, None)
            self._peers.pop(sid, None)

    def respond(self, request: Request, rows: Rows) -> AuthenticatedShare | None:
        sid = request.sid(self.group)
        with self._lock:
            pending = self._pending.pop(sid, None)
            peer = self._peers.pop(sid, None)
        if pending is None:
            raise ValueError("no live nonce")
        original, row, d, b = pending
        pos = original.pair.index(self.id)
        _check(original == request and rows[pos] == row, "changed signing request")
        session = Session(self.group, original, rows)
        _check(peer == rows[1 - pos], "missing or changed peer commitment")
        self._journal.consume(sid, row, request.proposal)

        with self._lock:
            if len(self._recent_sessions) >= MAX_RECENT_IA_SESSIONS:
                oldest = next(iter(self._recent_sessions))
                self._recent_sessions.pop(oldest, None)
                self._ia_openings.pop(oldest, None)
            self._recent_sessions[sid] = (original, rows)

        e = session.challenge
        if original.profile == b"bip340":
            if e == 0:
                return None
        elif not (0 < e < _LIMIT):
            return None

        raw_nonce = (session.nonce_parity * (d + session.factors[pos] * b)) % N
        raw_key = (e * session.key_parity * lagrange(original.pair)[self.id] * self._secret) % N
        raw_z = (raw_nonce + raw_key) % N

        peer_id = original.pair[1 - pos]
        if peer_id in self._pairwise_keys:
            mu = pairwise_mask_scalar(self._pairwise_keys[peer_id], sid, e, rows)
            masked_z = (raw_z + mu) % N if pos == 0 else (raw_z - mu) % N
        else:
            masked_z = raw_z
        return self.sign_share_value(original, masked_z)

    def _validate_ia_challenge(self, challenge: IAChallenge) -> tuple[int, Session]:
        """Refuse IA mask opening unless aggregate verification genuinely failed on a real signed session."""
        _check(self._blinding_secret is not None and bool(self.group.blinding_keys), "IA blinding keys unavailable")
        sid = challenge.sid
        with self._lock:
            recorded = self._recent_sessions.get(sid)
        _check(recorded is not None, "unknown or expired session for IA")
        rec_req, rec_rows = recorded
        _check(rec_req == challenge.request and rec_rows == challenge.rows, "IA transcript mismatch")
        a_id, b_id = rec_req.pair
        _check(self.id in (a_id, b_id), "signer not in IA pair")
        _check(
            verify_share_signature(self.group, rec_req, a_id, challenge.share_a, challenge.sig_a)
            and verify_share_signature(self.group, rec_req, b_id, challenge.share_b, challenge.sig_b),
            "IA requires pair-bound identity-authenticated Round-2 shares",
        )
        session = Session(self.group, rec_req, rec_rows)
        total = (challenge.share_a + challenge.share_b) % N
        _check(not session.verify_aggregate_scalar(total), "refusing IA opening on valid aggregate signature")
        peer_id = b_id if self.id == a_id else a_id
        return peer_id, session

    def ia_commit(self, challenge: IAChallenge) -> IASeal:
        """IA Round 1: Verify failed aggregate transcript and commit to Chaum-Pedersen DLEQ mask opening."""
        peer_id, _ = self._validate_ia_challenge(challenge)
        sid = challenge.sid
        assert self._blinding_secret is not None
        u_i = self._blinding_secret
        u_i_pub = self.group.blinding_keys[self.id - 1]
        u_p_pub = self.group.blinding_keys[peer_id - 1]
        u_p_pt = decode(u_p_pub)
        shared_pt33 = self._pairwise_points[peer_id]

        w = hedged_nonce_scalar(
            _be(u_i), u_i_pub, sid, domain=b"valun/fafrost/ia-dleq/1", salt=_id(self.id) + _id(peer_id)
        )
        t1_33 = _pub(w)
        t2_33 = encode(_mul(w, u_p_pt))
        c = _ia_dleq_challenge(
            self.group.context.digest,
            sid,
            self.id,
            peer_id,
            u_i_pub,
            u_p_pub,
            shared_pt33,
            t1_33,
            t2_33,
        )
        _check(c != 0, "zero IA DLEQ challenge")
        s_dleq = (w + c * u_i) % N
        opening = self.sign_ia_opening(
            IAMaskOpening(
                opener_id=self.id,
                peer_id=peer_id,
                sid=sid,
                shared_point=shared_pt33,
                dleq_t1=t1_33,
                dleq_t2=t2_33,
                dleq_s=s_dleq,
            )
        )
        _check(verify_ia_mask_opening(self.group, opening), "local IA DLEQ self-check failed")
        seal32 = _ia_seal_hash(sid, opening.body())
        with self._lock:
            self._ia_openings[sid] = opening
        return IASeal(
            opener_id=self.id,
            sid=sid,
            seal=seal32,
            signature=self.sign_ia_seal_bytes(sid, seal32),
        )

    def ia_reveal(self, challenge: IAChallenge, seals: Mapping[int, IASeal]) -> IAMaskOpening:
        """IA Round 2: Reveal DLEQ-certified shared blinding point K_{a,b}."""
        self._validate_ia_challenge(challenge)
        with self._lock:
            opening = self._ia_openings.get(challenge.sid)
        _check(opening is not None, "missing IA Round-1 commitment")
        return opening


@dataclass(frozen=True)
class SignedProof:
    proof: bytes
    session: Session
    partials: tuple[int, int]

    @property
    def signers(self) -> Pair:
        return self.session.request.pair

    @property
    def finality(self) -> ReceiptFinality | None:
        if self.session.request.profile == b"receipt":
            return ReceiptFinality.PROVISIONAL_UNTIL_L1
        return None

    def receipt(self) -> Receipt:
        req = self.session.request
        _check(req.profile == b"receipt", "wrong profile")
        return Receipt(req.proposal, self.proof, req.message)


class Coordinator:
    """FaFROST Coordinator with zero-IA happy path, 2-Round Post-Failure IA, and automatic 2-of-3 recovery."""

    def __init__(self, endpoints: Sequence[Endpoint]):
        self._members = {s.id: s for s in endpoints}
        _check(len(endpoints) == 3 and set(self._members) == set(IDS), "incomplete signer roster")
        self.group = self._members[1].group
        _check(all(s.group == self.group for s in endpoints), "inconsistent DKG")
        self._excluded: set[int] = set()
        self._certificates: list[TraitorFraudCertificate] = []
        self._transport_faults: list[TransportFault] = []
        self._ia_runs = 0
        self._lock = RLock()

    def quarantine(self, i: int) -> None:
        """Also usable as a candidate Ceremony's fault callback."""
        _id(i)
        with self._lock:
            self._excluded.add(i)

    @property
    def quarantined(self) -> frozenset[int]:
        with self._lock:
            return frozenset(self._excluded)

    @property
    def ia_runs(self) -> int:
        with self._lock:
            return self._ia_runs

    @property
    def fraud_certificates(self) -> tuple[TraitorFraudCertificate, ...]:
        with self._lock:
            return tuple(self._certificates)

    @property
    def transport_faults(self) -> tuple[TransportFault, ...]:
        with self._lock:
            return tuple(self._transport_faults)

    def _record_fault(self, cert: TraitorFraudCertificate, reason: str) -> Never:
        _check(verify_traitor_fraud_certificate(self.group, cert), "unverifiable fraud certificate")
        with self._lock:
            self._certificates.append(cert)
            self._excluded.add(cert.traitor_id)
        raise DomainFault(cert.traitor_id, reason, cert)

    def _record_transport_fault(
        self,
        kind: TraitorKind,
        domain_id: int,
        sid: bytes,
        req: Request,
        reason: str,
        *,
        stage: str = "",
    ) -> Never:
        fault = TransportFault(kind=kind, domain_id=domain_id, sid=sid, request=req, reason=reason, stage=stage)
        with self._lock:
            self._transport_faults.append(fault)
            self._excluded.add(domain_id)
        raise DomainFault(domain_id, reason)

    def sign_receipt(self, p: Proposal, message: bytes | None = None, *, pair: Pair = (1, 2)) -> SignedProof:
        """Use the raw envelope or a TEE message with H(envelope) as caller nonce."""
        if message is None:
            message = _receipt_message(p, self.group.key)
        return self._sign(p, b"receipt", message, pair)

    def sign_warrant(self, p: Proposal, message: bytes, *, pair: Pair = (1, 2)) -> SignedProof:
        """Sign a 65-byte ErgoScript-Schnorr (Blake2b-256, 0 < e, z < 2^255) ROLE_WARRANT message."""
        return self._sign(p, b"warrant", message, pair)

    def sign_bip340(self, p: Proposal, message32: bytes, *, pair: Pair = (1, 2)) -> SignedProof:
        _fixed(message32, 32)
        return self._sign(p, b"bip340", message32, pair)

    sign_schnorr64 = sign_bip340

    def sign_dlog(self, p: Proposal, message: bytes, *, pair: Pair = (1, 2)) -> SignedProof:
        return self._sign(p, b"dlog", message, pair)

    def sign_cand(self, p: Proposal, message: bytes, first_secret: int, *, pair: Pair = (1, 2)) -> SignedProof:
        return self._sign(p, b"cand", message, pair, first_secret)

    def sign_issuance(
        self, p: Proposal, message: bytes, issuance: Issuance, *, pair: Pair = (1, 2)
    ) -> SignedProof:
        issuance.validate()
        return self._sign(p, b"issue24", message, pair, issuance)

    def _sign(
        self,
        p: Proposal,
        profile: bytes,
        message: bytes,
        preferred: Pair,
        witness: int | Issuance | None = None,
    ) -> SignedProof:
        lagrange(preferred)
        for _ in range(256):
            excluded = self.quarantined
            healthy = [i for i in IDS if i not in excluded]
            _check(len(healthy) >= 2, "insufficient healthy domains")
            pair = preferred if excluded.isdisjoint(preferred) else (healthy[0], healthy[1])
            # Repeated RNG output must not repeat a sibling nonce on retry or failover.
            salt = H(
                b"F2/attempt/"
                + secrets.token_bytes(32)
                + _be(time_ns(), 8)
                + _be(next(_ATTEMPTS), 8)
                + self.group.context.digest
                + self.group.key
                + bytes(pair)
                + _frame(profile)
                + p.wire()
            )
            siblings = _Siblings.prepare(witness, message, salt) if witness is not None else None
            req = Request(p, profile, message, siblings.aux if siblings else b"", salt, pair)
            req.validate(self.group)
            try:
                result = self._attempt(req, siblings)
            except DomainFault as exc:
                self.quarantine(exc.domain)
                continue
            finally:
                for i in pair:
                    try:
                        self._members[i].abort(req)
                    except TimeoutError:
                        self.quarantine(i)
            if result is not None:
                return result
        raise ValueError("signing retry limit")

    def _commit(self, i: int, req: Request) -> Commitment:
        sid = req.sid(self.group)
        try:
            row = self._members[i].commit(req)
        except TimeoutError as exc:
            self._record_transport_fault(
                TraitorKind.SILENT_WITHHOLD, i, sid, req, "commitment timeout", stage="round1_commit"
            )
            raise AssertionError("unreachable") from exc
        except NonceReuse as exc:
            if (
                exc.proof is not None
                and exc.proof.offender_id == i
                and verify_replay_fraud_proof(self.group, exc.proof)
            ):
                self._record_fault(
                    TraitorFraudCertificate(
                        kind=TraitorKind.NONCE_REPLAY_SPLICE,
                        traitor_id=i,
                        sid=sid,
                        request=req,
                        replay_proof=exc.proof,
                        stage="round1_commit",
                    ),
                    "local replay detected",
                )
            self._record_transport_fault(
                TraitorKind.INVALID_COMMITMENT,
                i,
                sid,
                req,
                "commitment unavailable or reused",
                stage="round1_commit",
            )
        if type(row) is not Commitment or row.id != i or not _authenticated(self.group, sid, row):
            self._record_transport_fault(
                TraitorKind.INVALID_COMMITMENT, i, sid, req, "invalid commitment", stage="round1_commit"
            )
        return row

    def run_identifiable_abort(
        self,
        session: Session,
        z_a: AuthenticatedShare,
        z_b: AuthenticatedShare,
    ) -> TraitorFraudCertificate:
        """Execute 2-Round Post-Failure Identifiable Abort (IA) to pin the exact sabotaging domain."""
        with self._lock:
            self._ia_runs += 1
        req = session.request
        sid = req.sid(self.group)
        a_id, b_id = req.pair
        challenge = IAChallenge(
            sid=sid,
            request=req,
            rows=session.rows,
            share_a=int(z_a),
            sig_a=z_a.signature,
            share_b=int(z_b),
            sig_b=z_b.signature,
        )

        seals: dict[int, IASeal] = {}
        forged_seals: dict[int, IASeal] = {}
        for i in (a_id, b_id):
            member = self._members[i]
            if not hasattr(member, "ia_commit"):
                continue
            try:
                seal_i = member.ia_commit(challenge)  # type: ignore[attr-defined]
                if verify_ia_seal(self.group, seal_i) and seal_i.opener_id == i and seal_i.sid == sid:
                    seals[i] = seal_i
                elif type(seal_i) is IASeal:
                    forged_seals[i] = seal_i
            except (TimeoutError, ValueError):
                continue

        valid_openings: dict[int, IAMaskOpening] = {}
        forged_openings: dict[int, IAMaskOpening] = {}
        for i in (a_id, b_id):
            member = self._members[i]
            if not hasattr(member, "ia_reveal"):
                continue
            try:
                op_i = member.ia_reveal(challenge, seals)  # type: ignore[attr-defined]
                expected_seal = seals[i].seal if i in seals else None
                if (
                    verify_ia_mask_opening(self.group, op_i, expected_seal=expected_seal)
                    and op_i.opener_id == i
                    and op_i.sid == sid
                    and {op_i.opener_id, op_i.peer_id} == {a_id, b_id}
                ):
                    valid_openings[i] = op_i
                elif type(op_i) is IAMaskOpening:
                    forged_openings[i] = op_i
            except (TimeoutError, ValueError):
                continue

        _check(bool(valid_openings), "IA failed: no honest DLEQ mask opening received (f >= 2 corrupted)")
        certified_opening = next(iter(valid_openings.values()))
        pw_key = derive_pairwise_blinding_key(
            self.group.context.digest, a_id, b_id, certified_opening.shared_point
        )
        mu = pairwise_mask_scalar(pw_key, sid, session.challenge, session.rows)

        shares_by_id = {a_id: (int(z_a), z_a.signature), b_id: (int(z_b), z_b.signature)}
        for i in (a_id, b_id):
            val_i, sig_i = shares_by_id[i]
            if _mul(val_i) != session.expected_masked_point(i, mu):
                peer_id = b_id if i == a_id else a_id
                val_p, sig_p = shares_by_id[peer_id]
                kind = (
                    TraitorKind.FORGED_PAIRWISE_MASK
                    if (i in forged_openings or i in forged_seals)
                    else TraitorKind.BAD_MASKED_SHARE
                )
                cert = TraitorFraudCertificate(
                    kind=kind,
                    traitor_id=i,
                    sid=sid,
                    request=req,
                    rows=session.rows,
                    offending_share=val_i,
                    offending_share_sig=sig_i,
                    peer_share=val_p,
                    peer_share_sig=sig_p,
                    mask_opening=certified_opening,
                    forged_ia_opening=forged_openings.get(i),
                    forged_ia_seal=forged_seals.get(i),
                    stage="post_failure_ia",
                )
                _check(verify_traitor_fraud_certificate(self.group, cert), "internal IA certificate verification failed")
                return cert
        raise ValueError("IA invariant violation: aggregate failed yet both masked shares matched")

    def _attempt(self, req: Request, siblings: _Siblings | None) -> SignedProof | None:
        a, b = req.pair
        sid = req.sid(self.group)
        rows = (self._commit(a, req), self._commit(b, req))
        # Include the third replica so switching quorums cannot hide rollback.
        for row in rows:
            for i, member in self._members.items():
                if i == row.id or i in self.quarantined:
                    continue
                try:
                    member.observe(req, row)
                except NonceReuse as exc:
                    if (
                        exc.proof is not None
                        and verify_replay_fraud_proof(self.group, exc.proof)
                        and exc.proof.offender_id == row.id
                    ):
                        self._record_fault(
                            TraitorFraudCertificate(
                                kind=TraitorKind.NONCE_REPLAY_SPLICE,
                                traitor_id=row.id,
                                sid=sid,
                                request=req,
                                replay_proof=exc.proof,
                                stage="round1_observe",
                            ),
                            "peer detected replay",
                        )
                    cert = TraitorFraudCertificate(
                        kind=TraitorKind.FALSE_ACCUSATION,
                        traitor_id=i,
                        sid=sid,
                        request=req,
                        replay_proof=exc.proof,
                        accused_id=row.id,
                        accused_row=row,
                        accusation_signature=exc.accusation_signature,
                        stage="observer_replay_claim",
                    )
                    if verify_traitor_fraud_certificate(self.group, cert):
                        self._record_fault(cert, "signed false replay accusation")
                    self._record_transport_fault(
                        TraitorKind.FALSE_ACCUSATION,
                        i,
                        sid,
                        req,
                        "unsigned unproven replay accusation",
                        stage="observer_replay_claim",
                    )
                except ValueError as exc:
                    self._record_transport_fault(
                        TraitorKind.FALSE_ACCUSATION,
                        i,
                        sid,
                        req,
                        f"observer rejected valid commitment: {exc}",
                        stage="observer_replay_claim",
                    )
                except TimeoutError:
                    if i in req.pair:
                        self._record_transport_fault(
                            TraitorKind.SILENT_WITHHOLD, i, sid, req, "observer timeout", stage="round1_observe"
                        )
                    with self._lock:
                        self._transport_faults.append(
                            TransportFault(
                                kind=TraitorKind.SILENT_WITHHOLD,
                                domain_id=i,
                                sid=sid,
                                request=req,
                                reason="observer timeout",
                                stage="round1_observe",
                            )
                        )
                        self._excluded.add(i)
                    continue
        _check(self.quarantined.isdisjoint(req.pair), "signer quarantined during session")
        try:
            session = Session(self.group, req, rows)
        except DegenerateNonceError:
            return None

        e = session.challenge
        in_range = (e != 0) if req.profile == b"bip340" else (0 < e < _LIMIT)

        raw_resps: list[object] = []
        for i in req.pair:
            try:
                z_resp = self._members[i].respond(req, rows)
            except TimeoutError as exc:
                self._record_transport_fault(
                    TraitorKind.SILENT_WITHHOLD, i, sid, req, "response timeout", stage="round2_respond"
                )
                raise AssertionError("unreachable") from exc
            raw_resps.append(z_resp)

        if not in_range:
            return None

        # Fast-path aggregate check FIRST (zero extra curve verifications on the happy path!)
        if all(_is_int(r) and 0 <= int(r) < N for r in raw_resps):
            z0 = int(raw_resps[0])  # type: ignore[arg-type]
            z1 = int(raw_resps[1])  # type: ignore[arg-type]
            total = (z0 + z1) % N
            if total == 0 or (req.profile in (b"receipt", b"warrant") and total >= _LIMIT):
                agg_pt = decode(session.aggregate)
                pub_pt = decode(self.group.key)
                if session.nonce_parity == -1:
                    agg_pt = _point_neg(agg_pt)  # type: ignore[assignment]
                if session.key_parity == -1:
                    pub_pt = _point_neg(pub_pt)  # type: ignore[assignment]
                rhs = _from_jac(_j_add_mixed(_j_mul(e % N, pub_pt), agg_pt))
                if _mul(total) == rhs:
                    return None
            elif session.verify_aggregate_scalar(total):
                if req.profile in (b"receipt", b"warrant"):
                    proof = session.aggregate + _be(total)
                elif req.profile == b"bip340":
                    proof = session.aggregate[1:] + _be(total)
                else:
                    proof = _be(e, 24) + (siblings.responses(e) if siblings else b"") + _be(total)
                return SignedProof(proof, session, (raw_resps[0], raw_resps[1]))  # type: ignore[arg-type]

        # Aggregate verification failed!
        if not self.group.blinding_keys:
            # Legacy unmasked 131 B DKG fallback: identify invalid partial directly.
            for idx, i in enumerate(req.pair):
                r = raw_resps[idx]
                if not _is_int(r) or not session.verify_partial(i, int(r)):  # type: ignore[arg-type]
                    self._record_transport_fault(
                        TraitorKind.UNAUTHENTICATED_RESPONSE,
                        i,
                        sid,
                        req,
                        "invalid partial",
                        stage="round2_respond",
                    )
            raise ValueError("aggregate mismatch despite valid unmasked partials")

        # FaFROST mode: check pair-bound response authentication, then execute 2-Round Post-Failure IA.
        auth_shares: list[AuthenticatedShare] = []
        for idx, i in enumerate(req.pair):
            r = raw_resps[idx]
            sig = getattr(r, "signature", b"")
            val = int(r) if _is_int(r) else None
            if val is None or not verify_share_signature(self.group, req, i, val, sig):
                self._record_transport_fault(
                    TraitorKind.UNAUTHENTICATED_RESPONSE,
                    i,
                    sid,
                    req,
                    "missing or unauthenticated Round-2 response",
                    stage="round2_respond",
                )
            auth_shares.append(AuthenticatedShare(val, signer_id=i, sid=sid, signature=sig))

        cert = self.run_identifiable_abort(session, auth_shares[0], auth_shares[1])
        self._record_fault(cert, f"IA pinned traitor ({cert.kind.value})")
