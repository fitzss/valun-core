"""Two-of-three FROST for Valun receipts and native Ergo Sigma leaves.

Each enclave owns its Dealer, Signer and one durable NonceJournal shared across
roles. Use authenticated broadcast for seals/openings and nonce rows, private
authenticated channels for evaluations, and storage outside VM rollback.
The coordinator needs only public data and signer endpoints. Transports must
enforce deadlines (TimeoutError) and authenticate the sending domain.

Callers supply attestation-checked identities, policy-approved transaction
bytes, the initial finalized vault head and a trusted L1 confirmation lookup.
This module does no network I/O. The repository's Python curve arithmetic is
variable-time. Hardware isolation and side-channel review remain deployment
requirements.
"""

from __future__ import annotations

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
from .schnorr import (
    G,
    N,
    Point,
    compute_challenge,
    hedged_nonce_scalar,
    schnorr_sign,
    schnorr_verify,
)
from .schnorr import _point_add as add
from .schnorr import decode_point as decode
from .schnorr import encode_point as encode
from .zk_privacy import H_POINT, _point_sub
from .zk_range_and_clearing import _fast_mul_g_jac, _from_jac, _j_mul

DOMAINS = {1: "GCP_INTEL_TDX", 2: "GCP_AMD_SEV_SNP", 3: "AWS_NITRO"}
IDS = (1, 2, 3)
ROLE_HOT = 0x01
ROLE_RECEIPT = 0x02
MAX_PENDING_SESSIONS = 4
_PROFILES = (b"receipt", b"dlog", b"cand", b"issue24")
_ATTEMPTS = count()
UNIT = 100_000
MAX_VALUE = ((1 << 24) - 1) * UNIT
_HIGH = (1 << 23) - 1
_LIMIT = 1 << 255
Pair = tuple[int, int]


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
    _check(i in IDS, "unknown domain")
    return _be(i, 1)


def _frame(b: bytes) -> bytes:
    _check(type(b) is bytes, "immutable bytes required")
    return _be(len(b), 4) + b


def _scalar() -> int:
    return 1 + secrets.randbelow(N - 1)


def _mul(k: int, point: Point = G) -> Point:
    return _from_jac(_fast_mul_g_jac(k) if point == G else _j_mul(k, point))


def _pub(k: int) -> bytes:
    _check(type(k) is int and 0 < k < N, "invalid secret scalar")
    return encode(_mul(k))


def _sum(points: Iterable[Point]) -> Point:
    result = None
    for point in points:
        result = add(result, point)
    return result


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
        decode(_fixed(self.identity_key, 33))
        decode(_fixed(self.channel_key, 33))
        return _id(self.id) + self.identity_key + _fixed(self.evidence_digest) + self.channel_key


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
        _check(self.role in (ROLE_HOT, ROLE_RECEIPT), "unknown role")
        object.__setattr__(self, "roster", roster)
        self.wire()
        keys = {key[1:] for d in roster for key in (d.identity_key, d.channel_key)}
        _check(len(keys) == 6, "reused domain key")

    def wire(self) -> bytes:
        return (_fixed(self.network) + _fixed(self.vault_nft) + _fixed(self.policy_digest)
                + _be(self.epoch, 8) + _be(self.role, 1) + _fixed(self.ceremony_nonce)
                + b"".join(d.wire() for d in self.roster))

    @property
    def digest(self) -> bytes:
        return H(self.wire())


@dataclass(frozen=True)
class Group:
    context: DKGContext
    key: bytes
    verification_keys: tuple[bytes, ...]

    def __post_init__(self) -> None:
        public = decode(_fixed(self.key, 33))
        _check(type(self.verification_keys) is tuple and len(set(self.verification_keys)) == 3
               and len(self.verification_keys) == 3, "degenerate verification shares")
        for pair in combinations(IDS, 2):
            weights = lagrange(pair)
            reconstructed = _sum(_mul(weights[i], decode(_fixed(self.verification_keys[i - 1], 33)))
                                 for i in pair)
            _check(reconstructed == public, "Lagrange reconstruction failed")


@dataclass(frozen=True)
class KeyShare:
    group: Group
    id: int
    secret: int = field(repr=False)

    def __post_init__(self) -> None:
        _id(self.id)
        _check(_pub(self.secret) == self.group.verification_keys[self.id - 1], "verification share")


def _pok(ctx: bytes, dealer: int, points: bytes) -> int:
    return _num(H(b"F2/pok/" + ctx + _id(dealer) + points)) % N


def opening_seal(ctx: bytes, dealer: int, opening: bytes) -> bytes:
    return H(b"F2/commit/" + _fixed(ctx) + _id(dealer) + _fixed(opening, 131))


class Dealer:
    """Keep private coefficients local. Broadcast only the seal during round one."""

    def __init__(self, context: DKGContext, dealer: int):
        self.id = dealer
        self._ctx = context.digest
        self._a, self._b = _scalar(), _scalar()
        a, b = _pub(self._a), _pub(self._b)
        r = hedged_nonce_scalar(_be(self._a), a, self._ctx + _id(dealer) + b,
                                domain=b"valun/frost/dkg-pok/1")
        points = a + b + _pub(r)
        c = _pok(self._ctx, dealer, points)
        _check(c != 0, "zero PoK challenge")
        self._opening = points + _be((r + c * self._a) % N)
        self.seal = opening_seal(self._ctx, dealer, self._opening)

    def reveal(self, ceremony: Ceremony) -> bytes:
        ceremony.require_sealed(self.id, self._ctx, self.seal)
        return self._opening

    def evaluation(self, ceremony: Ceremony, recipient: int) -> bytes:
        """Send this value only to the specified recipient."""
        self.reveal(ceremony)
        _id(recipient)
        return _be((self._a + recipient * self._b) % N)


class DomainFault(ValueError):
    def __init__(self, domain: int, reason: str):
        self.domain = domain
        super().__init__(f"domain {domain}: {reason}")


class Ceremony:
    """A replica of the common broadcast transcript. A failed epoch is terminal."""

    def __init__(self, context: DKGContext, quarantine: Callable[[int], None] | None = None):
        self.context = context
        self._ctx = context.digest
        self._seals: dict[int, bytes] = {}
        self._opened: dict[int, tuple[Point, Point]] = {}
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
                _check(j not in self._opened and self._seals[j] == opening_seal(self._ctx, j, opening),
                       "opening does not match seal")
                a, b, r = (decode(opening[k:k + 33]) for k in (0, 33, 66))
                c, z = _pok(self._ctx, j, opening[:99]), _num(opening[99:])
                _check(c != 0 and z < N and _mul(z) == add(r, _mul(c, a)), "invalid PoK")
                self._opened[j] = (a, b)
            except ValueError as exc:
                self._fault(j, str(exc))

    def receive(self, recipient: int, deliveries: Mapping[int, bytes]) -> KeyShare:
        """Run separately inside each recipient using its three private deliveries."""
        with self._lock:
            _id(recipient)
            _check(not self._failed and len(self._opened) == 3 and set(deliveries) == set(IDS),
                   "incomplete or aborted DKG")
            secret = 0
            for j, (a, b) in self._opened.items():
                try:
                    s = _num(_fixed(deliveries[j]))
                    _check(s < N and _mul(s) == add(a, _mul(recipient, b)), "invalid Feldman share")
                except ValueError as exc:
                    self._fault(j, str(exc))
                secret = (secret + s) % N
            key = _sum(a for a, _ in self._opened.values())
            slope = _sum(b for _, b in self._opened.values())
            _check(key is not None and slope is not None, "degenerate polynomial")
            keys = tuple(encode(add(key, _mul(i, slope))) for i in IDS)
            return KeyShare(Group(self.context, encode(key), keys), recipient, secret)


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
            _check(all(x is None for x in (self.l1_vault_r8_hex, self.l1_anchor_height,
                                           self.l1_anchor_block_hash, self.l1_anchor_verified)),
                   "unexpected L1 fields")
        else:
            _hex(self.l1_vault_r8_hex, 32)
            _hex(self.l1_anchor_block_hash, 32)
            _check(type(self.l1_anchor_height) is int and self.l1_anchor_height >= 0, "invalid height")
            _check(type(self.l1_anchor_verified) is bool, "invalid anchor flag")

    def fields(self) -> dict[str, object]:
        fields: dict[str, object] = dict(schema=self.schema, peer_pubkey_hex=self.peer_pubkey_hex,
                                         audience=self.audience, issued_at=self.issued_at)
        if self.schema == _V2:
            fields.update(l1_vault_r8_hex=self.l1_vault_r8_hex, l1_anchor_height=self.l1_anchor_height,
                          l1_anchor_block_hash=self.l1_anchor_block_hash,
                          l1_anchor_verified=self.l1_anchor_verified)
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
        body = (_fixed(self.network) + _fixed(self.vault_nft) + _be(self.epoch, 8) + _be(self.slot, 8)
                + _fixed(self.parent_box_id) + _fixed(self.parent_root, 33) + _fixed(self.next_root, 33)
                + _fixed(self.policy_hash) + _fixed(self.journal_hash) + _fixed(self.unsigned_tx_hash))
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
        _check((self.network, self.vault_nft, self.epoch, self.policy_hash) ==
               (ctx.network, ctx.vault_nft, ctx.epoch, ctx.policy_digest), "foreign proposal")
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
        _check((winner.network, winner.vault_nft, winner.parent_box_id) ==
               (p.network, p.vault_nft, p.parent_box_id), "wrong confirmed parent")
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
    fields.update(caller_nonce_hex=H(p.wire()).hex(), ephemeral_pubkey_hex=key.hex(),
                  state_root_hex=p.next_root.hex())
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
    _check(type(fields) is dict and _canonical(fields) == raw and message == expected,
           "receipt envelope mismatch")


def verify_receipt_finality(receipt: Receipt, group: Group, *,
                            acks: Mapping[int, bytes] | None = None,
                            lookup: L1Lookup | None = None) -> ReceiptFinality:
    """Settlement/quota gate. Raise on provisional, superseded or invalid evidence.

    Identity acknowledgments cover the same bytes as the threshold signature.
    A known L1 winner takes precedence over acks.
    """
    p = receipt.proposal
    p.check_context(group.context)
    body = p.wire()
    message = body if receipt.message is None else receipt.message
    _check_receipt_body(p, group.key, message)
    _check(group.context.role == ROLE_RECEIPT and schnorr_verify(receipt.signature, message, group.key),
           "invalid receipt")
    if lookup is not None:
        spend = _confirmed(p, lookup)
        if spend is not None:
            _check(spend.proposal == p, "SUPERSEDED")
            return ReceiptFinality.FINAL_L1_CONFIRMED
    if acks is not None and set(acks) == set(IDS) and all(
        schnorr_verify(acks[d.id], message, d.identity_key) for d in group.context.roster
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
    return (type(row) is Commitment and type(row.signature) is bytes and len(row.signature) == 65
            and schnorr_verify(row.signature, _row_message(digest, sid, row),
                               group.context.roster[row.id - 1].identity_key))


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
        return (type(a) is Commitment and type(b) is Commitment
                and a.id == b.id == proof.offender_id
                and (proof.sid_a != proof.sid_b or a.row() != b.row())
                and (a.nonce_id == b.nonce_id or bool({a.hiding[1:], a.binding[1:]}
                                                     & {b.hiding[1:], b.binding[1:]}))
                and _authenticated(group, proof.sid_a, a, prior_context=proof.context_a)
                and _authenticated(group, proof.sid_b, b))
    except (TypeError, ValueError, AttributeError):
        return False


class NonceReuse(ValueError):
    """An ID, component (either sign), or local session was already claimed."""

    def __init__(self, reason: str, proof: ReplayFraudProof | None = None):
        self.proof = proof
        super().__init__(reason)


class NonceJournal:
    """One independent database per domain. No secret material is stored.

    Reservation already excludes reuse forever, even for interrupted sessions.
    Only a committed PUBLISHED -> CONSUMED transition permits a response.
    """

    def __init__(self, path: str | PathLike[str]):
        self._lock = RLock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30)
        try:
            mode = self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            _check(mode == "wal" or str(path) == ":memory:", "WAL unavailable")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript("""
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
            """)
            # Existing pending locks with unknown profiles remain closed until L1 reconciliation.
            with self._transaction() as db:
                if "profile" not in {col[1] for col in db.execute("PRAGMA table_info(locks)")}:
                    db.execute("ALTER TABLE locks ADD COLUMN profile BLOB")
                if "domain_id" not in {col[1] for col in db.execute("PRAGMA table_info(observed_signed)")}:
                    prior_obs = db.execute(
                        "SELECT id,sid,row,sig,hiding_x,binding_x,context FROM observed_signed"
                    ).fetchall()
                    db.execute("DROP TABLE observed_signed")
                    db.execute("""
                        CREATE TABLE observed_signed(
                            id BLOB PRIMARY KEY, domain_id INTEGER NOT NULL, sid BLOB NOT NULL,
                            row BLOB NOT NULL, sig BLOB NOT NULL, hiding_x BLOB NOT NULL,
                            binding_x BLOB NOT NULL, context BLOB,
                            UNIQUE(domain_id, hiding_x), UNIQUE(domain_id, binding_x))
                    """)
                    db.executemany(
                        "INSERT INTO observed_signed VALUES(?,?,?,?,?,?,?,?)",
                        [(nid, raw[0], sid, raw, sig, hx, bx, ctx)
                         for nid, sid, raw, sig, hx, bx, ctx in prior_obs],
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
                    db.execute("""
                        CREATE TABLE consumed_x_coords(
                            domain_id INTEGER NOT NULL, x BLOB NOT NULL, PRIMARY KEY(domain_id, x))
                    """)
                    db.executemany("INSERT OR IGNORE INTO consumed_x_coords VALUES(?,?)",
                                   [*scoped, *unmapped])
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
        db.execute("INSERT INTO observed_signed VALUES(?,?,?,?,?,?,?,?)",
                   (row.nonce_id, row.id, sid, row.row(), _fixed(row.signature, 65),
                    row.hiding[1:], row.binding[1:], context))

    @staticmethod
    def _collision(db: sqlite3.Connection, sid: bytes, row: Commitment) -> ReplayFraudProof | None:
        x, y = row.hiding[1:], row.binding[1:]
        matches = db.execute("""SELECT sid,row,sig,context FROM observed_signed
                                WHERE domain_id=? AND (id=? OR hiding_x IN (?,?) OR binding_x IN (?,?))""",
                             (row.id, row.nonce_id, x, y, x, y))
        for prior_sid, raw, sig, context in matches:
            if raw[0] == row.id and (prior_sid != sid or raw != row.row()):
                prior = Commitment(row.id, raw[1:34], raw[34:], sig)
                return ReplayFraudProof(row.id, prior_sid, prior, sid, row, context)
        return None

    def _claim(self, row: Commitment, sid: bytes | None, *, peer_sid: bytes | None = None,
               context: bytes | None = None) -> None:
        try:
            with self._transaction() as db:
                db.execute("INSERT INTO nonces VALUES(?,?,?)",
                           (row.nonce_id, sid, "RESERVED" if sid is not None else "OBSERVED"))
                db.executemany("INSERT INTO consumed_x_coords VALUES(?,?)",
                               [(row.id, row.hiding[1:]), (row.id, row.binding[1:])])
                if peer_sid is not None:
                    self._record(db, peer_sid, row, context)
        except sqlite3.IntegrityError as exc:
            with self._lock:
                proof = self._collision(self._db, peer_sid, row) if peer_sid is not None else None
            raise NonceReuse("replayed nonce, coordinate or session", proof) from exc

    def observe(self, sid: bytes | Commitment, row: Commitment | None = None, *,
                context: bytes | None = None) -> None:
        """Phase 5 uses the one-argument form for local, unsigned rows only."""
        if row is None:
            _check(type(sid) is Commitment and sid.signature == b"", "missing peer session")
            self._claim(sid, None)
        else:
            self._claim(row, None, peer_sid=_fixed(sid), context=context)

    def reserve(self, sid: bytes, row: Commitment) -> None:
        self._claim(row, _fixed(sid))

    def _transition(self, sid: bytes, row: Commitment, old: str, new: str,
                    proposal: Proposal | None = None, context: bytes | None = None) -> None:
        with self._transaction() as db:
            if proposal is not None:
                _check(self._status(db, proposal) == "PENDING", "inactive parent lock")
            changed = db.execute("UPDATE nonces SET state=? WHERE id=? AND sid=? AND state=?",
                                 (new, row.nonce_id, _fixed(sid), old))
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
            db.execute("INSERT OR IGNORE INTO heads VALUES(?,?,?,?,?)",
                       (wire[:64], p.parent_box_id, p.parent_root, wire[72:80], wire[64:72]))
            self._require_head(db, p)

    @staticmethod
    def _require_head(db: sqlite3.Connection, p: Proposal) -> None:
        wire = p.wire()
        head = db.execute("SELECT parent,root,slot,epoch FROM heads WHERE vault=?", (wire[:64],)).fetchone()
        _check(head is not None and head[:3] == (p.parent_box_id, p.parent_root, wire[72:80])
               and head[3] <= wire[64:72], "stale or uninitialized parent")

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
        _check(type(profile) is bytes and profile in _PROFILES
               and p.profile in (None, profile), "wrong profile")
        with self._transaction() as db:
            self._require_head(db, p)
            # Also prevent an epoch change from bypassing a pending sibling.
            pending = db.execute("SELECT body,profile FROM locks WHERE substr(lock_key,1,64)=? AND state='PENDING'",
                                 (wire[:64],)).fetchone()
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
            db.execute("INSERT INTO confirmed VALUES(?,?,?,?)",
                       (wire[:64], winner.parent_box_id, wire, spend.successor_box_id))
            db.execute("""UPDATE locks SET state='SUPERSEDED'
                          WHERE substr(lock_key,1,64)=? AND state='PENDING'""", (wire[:64],))
            db.execute("""INSERT INTO locks(lock_key,body,state) VALUES(?,?,'CONFIRMED')
                          ON CONFLICT(body) DO UPDATE SET state='CONFIRMED'""", (wire[:112], wire))
            db.execute("UPDATE heads SET parent=?, root=?, slot=?, epoch=? WHERE vault=?",
                       (spend.successor_box_id, winner.next_root, _be(winner.slot + 1, 8),
                        wire[64:72], wire[:64]))


# The statement is fixed by the transaction extension. On each attempt, rebuild
# the complete proof tree (including every simulated OR branch) from scratch.
_UNIT_POINT = _mul(UNIT, H_POINT)
_WEIGHTS = (_HIGH,) + tuple(1 << i for i in reversed(range(23)))


def shifted_digits(value: int) -> tuple[int, ...]:
    _check(type(value) is int and UNIT <= value <= MAX_VALUE and value % UNIT == 0,
           "invalid issuance value")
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
            points = self.digits[24 * j:24 * (j + 1)]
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
            _check(type(bit) is int and bit in (0, 1) and _pub(mask) == _options(point)[bit],
                   "wrong digit witness")

    @classmethod
    def prepare(cls, notes: Sequence[tuple[int, int]]) -> Issuance:
        """Build public extension points before serializing the unsigned tx.

        Each input is (value, Pedersen mask). Publish digits in extension 3,
        the shared reblind point in 4 and the note commitments in output R6.
        """
        _check(1 <= len(notes) <= 8, "batch size must be 1..8")
        rho = _scalar()
        commitments, digits, witnesses = [], [], []
        for value, mask in notes:
            bits = shifted_digits(value)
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
            row = proof[24 + 88 * i:24 + 88 * (i + 1)]
            left, right = _options(point)
            c = _num(row[:24])
            nodes.append(sigma._fs_cor([
                _recover(left, c, _num(row[24:56])),
                _recover(right, c ^ e, _num(row[56:])),
            ]))
        nodes.append(_recover(statement.reblind, e, _num(proof[-64:-32])))
        nodes.append(_recover(hot, e, _num(proof[-32:])))
        return e != 0 and H(_and(nodes) + message)[:24] == proof[:24]
    except (ValueError, TypeError):
        return False


def verify_dlog(hot: bytes, message: bytes, proof: bytes) -> bool:
    return sigma.verify_dlog_sigma(hot, message, proof)


def verify_cand(first: bytes, hot: bytes, message: bytes, proof: bytes) -> bool:
    return sigma.verify_cand_dlog_sigma([first, hot], message, proof)


def verify_receipt(key: bytes, message: bytes, proof: bytes) -> bool:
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
            return hedged_nonce_scalar(_be(x), pk, message, domain=b"valun/frost/sibling/1",
                                       salt=salt + label)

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


Rows = tuple[Commitment, Commitment]


def binding_factors(profile: bytes, sid: bytes, key: bytes, message: bytes,
                    aux: bytes, rows: Rows) -> dict[int, int]:
    _check(profile in _PROFILES, "unknown profile")
    decode(_fixed(key, 33))
    a, b = rows
    lagrange((a.id, b.id))
    packet = (b"F2/rho/" + _frame(profile) + _fixed(sid) + key + _frame(message)
              + _frame(aux) + a.row() + b.row())
    return {i: _num(H(packet + _id(i))) % N for i in (a.id, b.id)}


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
            points = _fixed(aux[len(_SHIFTED_CAND):], 99)
            for pos in range(0, 99, 33):
                decode(points[pos:pos + 33])
        else:
            _parse_leaf(aux)
    elif profile == b"issue24":
        # Left association puts all binary AND headers before the first OR.
        stride = len(_AND) + len(_OR) + 2 * _LEAF_SIZE
        size, remainder = divmod(len(aux) - _LEAF_SIZE, stride)
        _check(remainder == 0 and 24 <= size <= 192 and size % 24 == 0,
               "invalid issuance tree size")
        _check(aux.startswith(_AND * size), "invalid issuance conjunction")
        pos = len(_AND) * size
        for _ in range(size):
            _check(aux.startswith(_OR, pos), "invalid digit disjunction")
            pos += len(_OR)
            left = _parse_leaf(aux[pos:pos + _LEAF_SIZE])
            pos += _LEAF_SIZE
            right = _parse_leaf(aux[pos:pos + _LEAF_SIZE])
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
        return H(b"F2/session/" + group.context.digest + self.proposal.wire() + _fixed(self.salt))

    def validate(self, group: Group) -> None:
        p = self.proposal
        p.check_context(group.context)
        _check(type(self.pair) is tuple, "mutable signer pair")
        lagrange(self.pair)
        _check(type(self.message) is bytes and type(self.aux) is bytes and type(self.profile) is bytes,
               "mutable packet")
        _fixed(self.salt)
        _check(self.profile in _PROFILES, "unknown profile")
        _check(p.profile in (None, self.profile), "wrong profile")
        _validate_aux(self.profile, self.aux)
        _check(p.aux_digest is None or p.aux_digest == H(self.aux), "wrong aux digest")
        if self.profile == b"receipt":
            _check(group.context.role == ROLE_RECEIPT, "wrong role")
            _check_receipt_body(p, group.key, self.message)
        else:
            _check(group.context.role == ROLE_HOT, "wrong role")
            _check(H(self.message) == p.unsigned_tx_hash, "unsigned transaction mismatch")


class DegenerateNonceError(ValueError):
    """Discard this round and retry with fresh commitments."""


@dataclass(frozen=True)
class Session:
    group: Group
    request: Request
    rows: Rows
    factors: tuple[int, ...] = field(init=False)
    nonces: tuple[Point, ...] = field(init=False)
    aggregate: bytes = field(init=False)
    challenge: int = field(init=False)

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
        if req.profile == b"receipt":
            challenge = compute_challenge(aggregate, req.message, key)
        else:
            tree = _leaf(key, decode(aggregate))
            if req.aux:
                tree = sigma._fs_cand([req.aux, tree])
            challenge = H(tree + req.message)[:24]
        object.__setattr__(self, "factors", tuple(rho.values()))
        object.__setattr__(self, "nonces", nonces)
        object.__setattr__(self, "aggregate", aggregate)
        object.__setattr__(self, "challenge", _num(challenge))

    def verify_partial(self, i: int, z: int) -> bool:
        pair = self.request.pair
        if type(i) is not int or i not in pair or type(z) is not int or not 0 <= z < N:
            return False
        y = decode(self.group.verification_keys[i - 1])
        return _mul(z) == add(self.nonces[pair.index(i)], _mul(self.challenge * lagrange(pair)[i], y))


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
        _check(_pub(identity) == self.group.context.roster[self.id - 1].identity_key,
               "wrong identity secret")
        self._identity_secret = _be(identity)
        self._secret = share.secret
        self._journal = journal
        self._pending: dict[bytes, tuple[Request, Commitment, int, int]] = {}
        self._peers: dict[bytes, Commitment] = {}
        self._lock = RLock()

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
            row = Commitment(self.id, _pub(d), _pub(b))
            digest = self.group.context.digest
            sig = schnorr_sign(_row_message(digest, sid, row), self._identity_secret)
            row = replace(row, signature=sig)
            _check(_authenticated(self.group, sid, row), "invalid local commitment signature")
            self._journal.reserve(sid, row)
            self._journal.publish(sid, row, context=digest)
            self._pending[sid] = (request, row, d, b)
        return row

    def observe(self, request: Request, row: Commitment) -> None:
        request.validate(self.group)
        sid = request.sid(self.group)
        _check(_authenticated(self.group, sid, row), "invalid commitment signature")
        _check(row.id != self.id and row.id in request.pair, "wrong peer")
        with self._lock:
            if self.id in request.pair:
                _check(sid in self._pending and self._pending[sid][0] == request
                       and sid not in self._peers, "unexpected peer broadcast")
            self._journal.observe(sid, row, context=self.group.context.digest)
            if self.id in request.pair:
                self._peers[sid] = row

    def abort(self, request: Request) -> None:
        with self._lock:
            sid = request.sid(self.group)
            self._pending.pop(sid, None)
            self._peers.pop(sid, None)

    def respond(self, request: Request, rows: Rows) -> int | None:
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
        e = session.challenge
        if not 0 < e < _LIMIT:
            return None
        return (d + session.factors[pos] * b + e * lagrange(original.pair)[self.id] * self._secret) % N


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
    """Activate a full DKG roster and select two healthy signers per attempt."""

    def __init__(self, endpoints: Sequence[Endpoint]):
        self._members = {s.id: s for s in endpoints}
        _check(len(endpoints) == 3 and set(self._members) == set(IDS), "incomplete signer roster")
        self.group = self._members[1].group
        _check(all(s.group == self.group for s in endpoints), "inconsistent DKG")
        self._excluded: set[int] = set()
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

    def sign_receipt(self, p: Proposal, message: bytes | None = None, *,
                     pair: Pair = (1, 2)) -> SignedProof:
        """Use the raw envelope or a TEE message with H(envelope) as caller nonce."""
        if message is None:
            message = _receipt_message(p, self.group.key)
        return self._sign(p, b"receipt", message, pair)

    def sign_dlog(self, p: Proposal, message: bytes, *, pair: Pair = (1, 2)) -> SignedProof:
        return self._sign(p, b"dlog", message, pair)

    def sign_cand(self, p: Proposal, message: bytes, first_secret: int, *,
                  pair: Pair = (1, 2)) -> SignedProof:
        return self._sign(p, b"cand", message, pair, first_secret)

    def sign_issuance(self, p: Proposal, message: bytes, issuance: Issuance, *,
                      pair: Pair = (1, 2)) -> SignedProof:
        issuance.validate()
        return self._sign(p, b"issue24", message, pair, issuance)

    def _sign(self, p: Proposal, profile: bytes, message: bytes, preferred: Pair,
              witness: int | Issuance | None = None) -> SignedProof:
        lagrange(preferred)
        for _ in range(256):
            excluded = self.quarantined
            healthy = [i for i in IDS if i not in excluded]
            _check(len(healthy) >= 2, "insufficient healthy domains")
            pair = preferred if not excluded else (healthy[0], healthy[1])
            # Repeated RNG output must not repeat a sibling nonce on retry or failover.
            salt = H(b"F2/attempt/" + secrets.token_bytes(32) + _be(time_ns(), 8)
                     + _be(next(_ATTEMPTS), 8) + self.group.context.digest + self.group.key
                     + bytes(pair) + _frame(profile) + p.wire())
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
        try:
            row = self._members[i].commit(req)
        except (TimeoutError, NonceReuse) as exc:
            raise DomainFault(i, "commitment unavailable or reused") from exc
        if (type(row) is not Commitment or row.id != i
                or not _authenticated(self.group, req.sid(self.group), row)):
            raise DomainFault(i, "invalid commitment")
        return row

    def _attempt(self, req: Request, siblings: _Siblings | None) -> SignedProof | None:
        a, b = req.pair
        rows = (self._commit(a, req), self._commit(b, req))
        # Include the third replica so switching quorums cannot hide rollback.
        for row in rows:
            for i, member in self._members.items():
                if i == row.id or i in self.quarantined:
                    continue
                try:
                    member.observe(req, row)
                except NonceReuse as exc:
                    if (exc.proof is not None and verify_replay_fraud_proof(self.group, exc.proof)
                            and exc.proof.offender_id == row.id):
                        raise DomainFault(row.id, "peer detected replay") from exc
                    raise DomainFault(i, "unproven replay accusation") from exc
                except TimeoutError as exc:
                    raise DomainFault(i, "observer timeout") from exc
        _check(self.quarantined.isdisjoint(req.pair), "signer quarantined during session")
        try:
            session = Session(self.group, req, rows)
        except DegenerateNonceError:
            return None
        e = session.challenge
        parts = []
        for i in req.pair:
            try:
                z = self._members[i].respond(req, rows)
            except TimeoutError as exc:
                raise DomainFault(i, "response timeout") from exc
            if not 0 < e < _LIMIT:
                continue
            if z is None or not session.verify_partial(i, z):
                raise DomainFault(i, "invalid partial")
            parts.append(z)
        if not 0 < e < _LIMIT:
            return None
        total = sum(parts) % N
        if total == 0 or (req.profile == b"receipt" and total >= _LIMIT):
            return None
        _check(_mul(total) == add(decode(session.aggregate), _mul(e, decode(self.group.key))),
               "invalid aggregate")
        if req.profile == b"receipt":
            proof = session.aggregate + _be(total)
        else:
            proof = _be(e, 24) + (siblings.responses(e) if siblings else b"") + _be(total)
        return SignedProof(proof, session, (parts[0], parts[1]))
