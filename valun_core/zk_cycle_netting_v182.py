"""Private V18.2 assembly and public verification, using the project's secp256k1.

Only extensions and public registers go on the wire. Keep openings, real
edges, the permutation and all signing witnesses private. Authenticated
issuance and endpoint approval of successor rights are external requirements.
The Python arithmetic is variable time. Ergo signs its own Sigma transcript.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from importlib.resources import files

from .cbor import blake2b256
from .ergo_tx import sigma_byte, sigma_coll_group_element, sigma_group_element, sigma_int, vlq_encode
from .schnorr import N, decode_point, hedged_nonce_scalar
from .v20_microkernel import V20_MAX_MATURITY
from .zk_privacy import H_POINT, _point_neg
from .zk_range_and_clearing import (
    _fast_batch_to_bytes,
    _fast_mul_g_jac,
    _fast_mul_h_jac,
    _from_jac,
    _j_add,
    _j_add_mixed,
    _j_double,
    _j_mul,
    _j_neg,
    _to_jac,
    fast_pedersen_commit,
)

V182_MAX_P2P_WIRE_BYTES = 98_304
V182_TARGET_K = 8
V182_BASE_RADIX = 16
V182_SHUFFLE_ENTROPY_BITS = math.log2(math.factorial(V182_TARGET_K))
V182_MAX_MATURITY = 2_147_481_487
V182_COVENANT_FILENAME = "v18_constant_shape_zeroleak_v2.es"
V182_VM_PROOFS_FILENAME = "V182_ZK_SHUFFLE_VM_PROOFS.json"
V182_TREE_HASH = "d613aaaa34c80b4218607a473755e6b9b5a6d301fe14295ad6532168de66fa76"
_U64 = 2**64 - 1
_DOMAIN = b"valun/v18.2/range64/1"


def _bounded(x: int, low: int, high: int, name: str) -> int:
    if type(x) is not int or not low <= x <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")
    return x


def _scalar() -> int:
    return secrets.randbelow(N - 1) + 1


def _commit(x: int, mask: int) -> bytes:
    return fast_pedersen_commit(x, mask)[0]


def quaternary_witness(value: int, blinding: int) -> tuple[tuple[bytes, ...], tuple[int, ...]]:
    """MSB-first extension points and PRIVATE DLog witnesses for Ergo range64."""
    _bounded(value, 0, _U64, "value")
    _bounded(blinding, 1, N - 1, "blinding")
    while True:
        masks = [_scalar() for _ in range(31)]
        last = (blinding - sum(r << (62 - 2 * i) for i, r in enumerate(masks))) % N
        if last:
            masks.append(last)
            break
    points = tuple(_commit((value >> (62 - 2 * i)) & 3, r) for i, r in enumerate(masks))
    return points, tuple(masks)


@dataclass(frozen=True)
class RangeProof:
    """Public off-chain CDS transcript. Each row contains four (challenge, response) pairs."""

    commitment: bytes
    digits: tuple[bytes, ...]
    rows: tuple[tuple[tuple[int, int], ...], ...]


def _branches(point: bytes):
    p = _to_jac(decode_point(point))
    for _ in range(4):
        yield _from_jac(p)
        p = _j_add_mixed(p, _point_neg(H_POINT))


def _announcement(p, e, z):
    return _j_add(_fast_mul_g_jac(z), _j_neg(_j_mul(e, p)))


def _root(commitment, digits, announcements):
    transcript = _DOMAIN + commitment + b"".join(digits) + b"".join(_fast_batch_to_bytes(announcements))
    return int.from_bytes(blake2b256(transcript), "big") % N


def prove_quaternary_range64(value: int, blinding: int | None = None) -> RangeProof:
    """Prove an unsigned opening with 32 parallel one-of-four Schnorr OR proofs."""
    r = _scalar() if blinding is None else blinding
    digits, masks = quaternary_witness(value, r)
    commitment = _commit(value, r)
    statement = commitment + b"".join(digits)
    aux = secrets.token_bytes(32)
    rows, announcements, nonces = [], [], []
    for i, (digit, mask) in enumerate(zip(digits, masks)):
        real = (value >> (62 - 2 * i)) & 3
        nonce = hedged_nonce_scalar(
            mask.to_bytes(32, "big"),
            _commit(0, mask),
            statement,
            domain=_DOMAIN + b"/nonce",
            aux_rand=aux,
            salt=bytes([i]),
        )
        nonces.append((real, nonce))
        row = []
        for j, p in enumerate(_branches(digit)):
            if j == real:
                row.append((0, 0))
                announcements.append(_fast_mul_g_jac(nonce))
            else:
                e, z = _scalar(), _scalar()
                row.append((e, z))
                announcements.append(_announcement(p, e, z))
        rows.append(row)
    challenge = _root(commitment, digits, announcements)
    for row, mask, (real, nonce) in zip(rows, masks, nonces):
        e = (challenge - sum(pair[0] for pair in row)) % N
        row[real] = (e, (nonce + e * mask) % N)
    return RangeProof(commitment, digits, tuple(map(tuple, rows)))


def verify_quaternary_range64(proof: RangeProof, *, commitment: bytes | None = None) -> bool:
    """Verify both Horner reconstruction and digit membership, optionally pinned to R5."""
    if not isinstance(proof, RangeProof) or (commitment is not None and proof.commitment != commitment):
        return False
    try:
        if len(proof.digits) != 32 or len(proof.rows) != 32:
            return False
        total = None
        for digit in proof.digits:
            total = _j_add_mixed(_j_double(_j_double(total)), decode_point(digit))
        if _from_jac(total) != decode_point(proof.commitment):
            return False
        announcements, sums = [], []
        for digit, row in zip(proof.digits, proof.rows, strict=True):
            if len(row) != 4:
                return False
            for p, (e, z) in zip(_branches(digit), row, strict=True):
                _bounded(e, 0, N - 1, "challenge")
                _bounded(z, 0, N - 1, "response")
                announcements.append(_announcement(p, e, z))
            sums.append(sum(e for e, _ in row) % N)
        return sums == [_root(proof.commitment, proof.digits, announcements)] * 32
    except (TypeError, ValueError, KeyError):
        return False


@dataclass(frozen=True)
class ShuffleWitness:
    picks: tuple[bytes, ...]
    slots: tuple[int, ...] = field(repr=False)
    masks: tuple[int, ...] = field(repr=False)


def _permutation(slots):
    k = len(slots)
    if k not in (4, 8) or any(type(j) is not int for j in slots) or sorted(slots) != list(range(k)):
        raise ValueError("expected a permutation of four or eight output slots")


def build_base16_shuffle_witness(permutation: Sequence[int] | None = None) -> ShuffleWitness:
    """Map input i to output slots[i]. Only the picks are public."""
    slots = (
        tuple(permutation) if permutation is not None else tuple(secrets.SystemRandom().sample(range(8), 8))
    )
    _permutation(slots)
    while True:
        masks = tuple(_scalar() for _ in slots[1:])
        last = -sum(masks) % N
        if last:
            masks += (last,)
            break
    picks = tuple(_commit(V182_BASE_RADIX**j, r) for j, r in zip(slots, masks))
    return ShuffleWitness(picks, slots, masks)


def verify_base16_shuffle_witness(witness: ShuffleWitness) -> bool:
    """Private preflight. Check each selected opening and the public group sum."""
    if not isinstance(witness, ShuffleWitness):
        return False
    try:
        _permutation(witness.slots)
        acc = None
        for i, (pick, j, r) in enumerate(zip(witness.picks, witness.slots, witness.masks, strict=True)):
            _bounded(r, 1, N - 1, "selector mask")
            if pick != _commit(V182_BASE_RADIX**j, r):
                return False
            acc = _j_add_mixed(acc, decode_point(pick))
            acc = _j_add(acc, _j_neg(_fast_mul_h_jac(V182_BASE_RADIX**i)))
        return _from_jac(acc) is None
    except (TypeError, ValueError):
        return False


@dataclass(frozen=True, repr=False)
class Obligation:
    """Private canonical scalar identities, unique bill/terms digest and unsigned face."""

    debtor: int
    creditor: int
    amount: int
    terms: int

    def __post_init__(self):
        for name in ("debtor", "creditor", "terms"):
            _bounded(getattr(self, name), 0, N - 1, name)
        _bounded(self.amount, 0, _U64, "amount")


@dataclass(frozen=True, repr=False)
class Lot:
    """A private opening. Serialize only r5 and r9 into the amount and identity registers."""

    edge: Obligation
    masks: tuple[int, int, int, int] = field(default_factory=lambda: tuple(_scalar() for _ in range(4)))

    def __post_init__(self):
        if len(self.masks) != 4 or len(set(self.masks)) != 4:
            raise ValueError("expected four distinct masks")
        for mask in self.masks:
            _bounded(mask, 1, N - 1, "mask")

    @property
    def r5(self) -> bytes:
        return _commit(self.edge.amount, self.masks[3])

    @property
    def r9(self) -> tuple[bytes, ...]:
        e = self.edge
        return tuple(_commit(x, r) for x, r in zip((e.debtor, e.creditor, e.terms), self.masks[:3]))


def _check_walk(lots, delta):
    _bounded(delta, 1000, _U64, "delta")
    if len({lot.edge.terms for lot in lots}) != len(lots):
        raise ValueError("duplicate bill terms")
    for i, lot in enumerate(lots):
        if lots[i - 1].edge.creditor != lot.edge.debtor:
            raise ValueError("cycle walk is not closed")
        if lot.edge.amount < delta:
            raise ValueError("face below delta")


def pad_cycle_to_k8(cycle: Sequence[Lot | Obligation], delta: int) -> tuple[Lot, ...]:
    """Preserve existing openings. Splice self-edges immediately before real outflows.

    New lots need authenticated issuance before spending. Each self-edge
    nets to zero but retains a positive residual for a mature creditor claim.
    """
    real = tuple(x if isinstance(x, Lot) else Lot(x) for x in cycle)
    k = len(real)
    if not 2 <= k <= V182_TARGET_K or len({lot.edge.debtor for lot in real}) != k:
        raise ValueError("expected 2..8 distinct real vertices")
    _check_walk(real, delta)
    if k == V182_TARGET_K:
        return real
    if delta == _U64:
        raise ValueError("no room for positive cover slack at uint64 maximum")
    residuals = [lot.edge.amount - delta for lot in real if lot.edge.amount > delta]
    # A fully cancelled cycle has no positive residuals to sample.
    slack_limit = min(delta, _U64 - delta)
    count, extra = divmod(V182_TARGET_K - k, k)
    result = []
    for i, lot in enumerate(real):
        u = lot.edge.debtor
        for _ in range(count + int(i < extra)):
            slack = secrets.choice(residuals) if residuals else 1 + secrets.randbelow(slack_limit)
            result.append(Lot(Obligation(u, u, delta + slack, _scalar())))
        result.append(lot)
    _check_walk(result, delta)
    return tuple(result)


@dataclass(frozen=True, repr=False)
class RollWitness:
    outputs: tuple[Lot, ...]
    extensions: tuple[dict[str, str], ...]
    secrets: tuple[tuple[int, ...], ...]
    shuffle: ShuffleWitness


def build_roll_witness(lots: Sequence[Lot], delta: int, floor: int = 1000) -> RollWitness:
    """Action 0. Add both endpoint authorizations per input at signing time.

    Retain one auth token per output, including zero residuals. Supply fresh
    R4/R6/R8 and the unchanged R7 separately. Gate the final signed bytes.
    """
    k = len(lots)
    if k not in (4, 8):
        raise ValueError("unsupported cycle bucket")
    _check_walk(lots, delta)
    _bounded(floor, 1000, min(delta, 2**62 - 1), "floor")
    shuffle = build_base16_shuffle_witness(secrets.SystemRandom().sample(range(k), k))
    rd = _scalar()
    witnesses = [[] for _ in lots]
    residuals = []
    for i, lot in enumerate(lots):
        e = lot.edge
        out = Lot(Obligation(e.debtor, e.creditor, e.amount - delta, e.terms))
        residuals.append(out)
        witnesses[i].append((lot.masks[1] - lots[(i + 1) % k].masks[0]) % N)
        witnesses[0].extend((shuffle.masks[i], (lot.masks[3] - rd - out.masks[3]) % N))
        witnesses[0].extend((a - b) % N for a, b in zip(lot.masks[:3], out.masks[:3]))
    outputs = tuple(residuals[shuffle.slots.index(j)] for j in range(k))
    hidden = [p for lot in (*lots, *outputs) for p in (lot.r5, *lot.r9)]
    if len(set(hidden)) != 8 * k:
        raise ValueError("reused R5/R9 commitment")
    extensions = []
    for i, out in enumerate(outputs):
        digits, masks = quaternary_witness(out.edge.amount, out.masks[3])
        witnesses[i].extend(masks)
        extensions.append({"0": sigma_byte(0), "1": sigma_int(i), "4": sigma_coll_group_element(digits)})
    digits, masks = quaternary_witness(delta - floor, rd)
    extensions[0].update(
        {
            "2": sigma_group_element(_commit(delta, rd)),
            "3": sigma_coll_group_element(shuffle.picks),
            "5": sigma_coll_group_element(digits),
        }
    )
    witnesses[0].extend(masks)
    return RollWitness(outputs, tuple(extensions), tuple(map(tuple, witnesses)), shuffle)


@dataclass(frozen=True)
class AtomicEscrowLock:
    """Evidence supplied by the authenticated V20 lock validator, scoped to one outpoint."""

    bill_id: bytes
    cycle_id: bytes
    lock_box_id: bytes
    atomic: bool


def validate_v20_backed_escrow_terms(
    *,
    return_hash: bytes,
    claim_hash: bytes,
    v18_maturity: int,
    bank_maturity: int,
    bill_id: bytes,
    cycle_id: bytes,
    escrow_lock: AtomicEscrowLock | None,
) -> None:
    """Check the backing terms before issuance. The caller must authenticate
    the unspent lock and its exclusive release covenant against the UTXO set.
    At equality timeout opens at registration start. Execution still needs
    inclusion before the end of the 2,160-block registration window.
    """
    if not isinstance(escrow_lock, AtomicEscrowLock) or escrow_lock.atomic is not True:
        raise ValueError("atomic escrow lock required")
    for digest in (
        return_hash,
        claim_hash,
        bill_id,
        cycle_id,
        escrow_lock.bill_id,
        escrow_lock.cycle_id,
        escrow_lock.lock_box_id,
    ):
        if type(digest) is not bytes or len(digest) != 32:
            raise ValueError("expected 32-byte hashes and IDs")
    if return_hash == claim_hash:
        raise ValueError("return and claim destinations must differ")
    if (escrow_lock.bill_id, escrow_lock.cycle_id) != (bill_id, cycle_id):
        raise ValueError("lock does not bind the backing bill to this cycle")
    _bounded(bank_maturity, 1, V20_MAX_MATURITY, "bank maturity")
    _bounded(v18_maturity, 1, V182_MAX_MATURITY, "cycle maturity")
    if v18_maturity > bank_maturity:
        raise ValueError("cycle maturity exceeds bank maturity")


class V182WireLimitError(ValueError):
    """The signed transaction exceeds policy or uses noncanonical input extensions."""


def signed_size_gate(raw_tx_bytes: bytes, *, max_bytes: int = V182_MAX_P2P_WIRE_BYTES) -> int:
    """Check the final, immutable ErgoTransaction serialization and return its size.

    Parse input framing and exact extension schemas, including the empty
    sponsor map. Reject extra entries even below the cap. This gate assumes
    consensus verification of proofs and outputs by the signer.
    """
    _bounded(max_bytes, 1, V182_MAX_P2P_WIRE_BYTES, "max_bytes")
    if type(raw_tx_bytes) is not bytes or not 0 < len(raw_tx_bytes) <= max_bytes:
        raise V182WireLimitError("expected nonempty signed bytes within the wire limit")
    pos = 0

    def take(n):
        nonlocal pos
        pos += n
        if pos > len(raw_tx_bytes):
            raise V182WireLimitError("truncated transaction")
        return raw_tx_bytes[pos - n : pos]

    def count():
        value = 0
        for shift in (0, 7, 14):
            b = take(1)[0]
            value |= (b & 127) << shift
            if b < 128:
                if value > 65535 or len(vlq_encode(value)) != 1 + shift // 7:
                    break
                return value
        raise V182WireLimitError("invalid unsigned short")

    k = count() - 1
    if k not in (1, 4, 8):
        raise V182WireLimitError("invalid input count")
    for i in range(k + 1):
        take(32)
        size = count()
        # Proof sizes follow the reduced Sigma tree. In particular a solo
        # return must not smuggle a creditor's unused range in slot 4.
        if i == k:
            legal = (56, 144)
        elif k == 1:
            legal = (56, 144, 6456)
        elif i == 0:
            legal = (15768,) if k == 4 else (24504,)
        else:
            legal = (6520,)
        if size not in legal:
            raise V182WireLimitError("noncanonical proof length")
        take(size)
        entries = take(1)[0]
        if i == k:
            if entries:
                raise V182WireLimitError("unexpected sponsor extension")
            continue
        expected = {0: (bytes([2, int(k == 1)]), 0)}
        if k > 1 or size == 6456:
            expected[4] = (b"\x13\x20", 32)
        if k > 1:
            expected[1] = (bytes([4, 2 * i]), 0)
            if i == 0:
                expected.update({2: (b"\x07", 1), 3: (bytes([19, k]), k), 5: (b"\x13\x20", 32)})
        if len(expected) != entries:
            raise V182WireLimitError("unexpected extension count")
        for _ in range(entries):
            key = take(1)[0]
            if key not in expected:
                raise V182WireLimitError("duplicate or unexpected extension")
            prefix, points = expected.pop(key)
            if take(len(prefix)) != prefix:
                raise V182WireLimitError("noncanonical extension value")
            for _ in range(points):
                if take(33)[0] not in (2, 3):
                    raise V182WireLimitError("invalid point encoding")
    if count() != 0 or count() != int(k > 1):
        raise V182WireLimitError("unexpected data inputs or token dictionary")
    if k > 1:
        take(32)
    if count() != k + 1 or pos >= len(raw_tx_bytes):
        raise V182WireLimitError("invalid output count or missing outputs")
    return len(raw_tx_bytes)


def load_v182_covenant_metadata() -> dict:
    base = files("valun_core").joinpath("package_data")
    source = base.joinpath(V182_COVENANT_FILENAME).read_text(encoding="ascii")
    receipt = json.loads(base.joinpath(V182_VM_PROOFS_FILENAME).read_bytes())
    tree = bytes.fromhex(receipt["ergo_tree_hex"])
    if (
        hashlib.sha256(source.encode("ascii")).hexdigest() != receipt["source_sha256"]
        or blake2b256(tree).hex() != receipt["ergo_tree_blake2b256"]
        or receipt["ergo_tree_blake2b256"] != V182_TREE_HASH
        or len(tree) != receipt["ergo_tree_bytes"]
    ):
        raise ValueError("V18.2 source or compiled tree mismatch")
    keys = ("source_sha256", "ergo_tree_bytes", "ergo_tree_blake2b256", "ergo_tree_hex")
    covenant = {key: receipt[key] for key in keys}
    return {"covenant": dict(covenant, file=V182_COVENANT_FILENAME, source=source), "vm_proofs": receipt}
