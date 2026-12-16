"""Offline Phase 5 Taproot and Ergo adaptor transcripts.

These variable-time primitives have no wallet, broadcast or chain lookup.
Authenticate funding terms (including R8/R9), observed heights, fee coins and
watcher state independently. Publishing a completed witness reveals t even
if the transaction never confirms. Never reuse a signing key between rails.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from hashlib import sha256
from importlib.resources import files

from . import ergo_sigma_prover as sigma
from . import frost_threshold as frost
from . import taproot as btc
from .cbor import blake2b256
from .ergo_tx import sigma_coll_byte, sigma_group_element, vlq_encode
from .frost_threshold import _mul
from .schnorr import G, N, _point_add as add, decode_point, encode_point, hedged_nonce_scalar

V100_MAX_LOCKED_TOKENS = 31
CSV_BLOCKS = 36
CLAIM_SEQUENCE = 0xFFFFFFFD
CLAIM_VBYTES = 262
MAX_MONEY = 21_000_000 * 100_000_000
SINGLE_ACP = b"\x83"
TREE_DIGEST = "1c426a782a4803b83cf60b2a69c6f901d18050cce8fb4367a4ad03a6023ce743"


class SlotAlignmentError(ValueError):
    """The vault and its exact principal payout must occupy slot zero."""


class MainnetActivationBlockedError(ValueError):
    """Missing authenticated clearance for real BTC."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _fixed(data: bytes, size: int) -> bytes:
    _require(type(data) is bytes and len(data) == size, f"expected {size} bytes")
    return data


def _int(n: int, low: int, high: int) -> int:
    _require(type(n) is int and low <= n <= high, f"expected integer in [{low}, {high}]")
    return n


def _be(n: int) -> bytes:
    return n.to_bytes(32, "big")


def _num(raw: bytes) -> int:
    return int.from_bytes(raw, "big")


def _scalar(raw: bytes) -> int:
    return _int(_num(_fixed(raw, 32)), 1, N - 1)


def _sha(raw: bytes) -> bytes:
    return sha256(raw).digest()


def _point(raw: bytes) -> tuple[int, int]:
    return decode_point(_fixed(raw, 33))


def _secret(t: int, point: bytes) -> None:
    _require(_mul(_int(t, 1, N - 1)) == _point(point), "wrong adaptor secret or parity")


# No production authority was provisioned for this offline release. A future
# release must pin its verification key here, never take it from the caller.
_READINESS_KEY: bytes | None = None


@dataclass(frozen=True, slots=True)
class ReadinessAttestation:
    """Evidence includes the vendor enrollment and Core 28+ TRUC/CSV rehearsal."""

    basis_verification: bool
    fitz_decision_2_authorized: bool
    network_guardrails_verified: bool
    distinct_live_lnd_endpoints_verified: bool
    regtest_rehearsal_verified: bool
    fitz_mainnet_signoff: bool
    evidence_digest: bytes
    signature: bytes

    def message(self) -> bytes:
        flags = (self.basis_verification, self.fitz_decision_2_authorized,
                 self.network_guardrails_verified, self.distinct_live_lnd_endpoints_verified,
                 self.regtest_rehearsal_verified, self.fitz_mainnet_signoff)
        _require(all(flag is True for flag in flags), "incomplete readiness")
        _require(_fixed(self.evidence_digest, 32) != bytes(32), "empty evidence")
        return btc.tagged_hash("REAL-BTC-READINESS-GATE", b"v100/phase5/mainnet/"
                               + bytes(flags) + self.evidence_digest)


def assert_btc_network_allowed(network, readiness_attestation=None) -> None:
    if type(network) is str and network in ("offline", "regtest", "signet"):
        return
    att = readiness_attestation
    if (type(network) is str and network == "mainnet" and _READINESS_KEY is not None
            and type(att) is ReadinessAttestation):
        try:
            if btc.bip340_verify(_READINESS_KEY, att.message(), _fixed(att.signature, 64)):
                return
        except ValueError:
            pass
    raise MainnetActivationBlockedError("REAL-BTC-READINESS-GATE required or unknown network")


def load_v100_adaptor_lock_metadata() -> dict:
    data = files("valun_core").joinpath("package_data")
    source = data.joinpath("v100_adaptor_lock.es").read_text("ascii")
    receipt = json.loads(data.joinpath("V100_ADAPTOR_LOCK_VM_PROOFS.json").read_text("ascii"))
    compiled = receipt["compiled"]
    tree = bytes.fromhex(compiled["ergo_tree_hex"])
    _require(_sha(source.encode("ascii")).hex() == compiled["source_sha256"]
             == "ae014ea7eee3f607b03a1937acda3440aafeedab567323f95553725c83e40b17"
             and blake2b256(tree).hex() == compiled["ergo_tree_blake2b256"] == TREE_DIGEST
             and len(tree) == compiled["ergo_tree_bytes"] == 475
             and receipt["cases_passed"] == receipt["cases_total"] == len(receipt["cases"]) >= 25,
             "adaptor lock source, tree or receipt mismatch")
    return dict(compiled, source=source, receipt=receipt)


def _keys(keys: tuple[bytes, bytes]) -> None:
    _require(type(keys) is tuple and len(keys) == 2 and keys[0] != keys[1],
             "expected two distinct ordered keys")
    for key in keys:
        _point(key)


def adaptor_lock_registers(keys, refund_pk, deadline, claim_script, refund_script,
                           terms_hash, swap_id, *, tokens) -> dict[str, str]:
    """Build R4..R9. Tokens are (id32, amount) pairs for the same funding box."""
    _keys(keys)
    _point(refund_pk)
    _int(len(tokens), 0, V100_MAX_LOCKED_TOKENS)
    ids = set()
    for token_id, amount in tokens:
        ids.add(_fixed(token_id, 32))
        _int(amount, 1, 2**63 - 1)
    _require(len(ids) == len(tokens), "duplicate token")
    for script in (claim_script, refund_script):
        _require(type(script) is bytes and 0 < len(script) <= 4096, "invalid destination script")
    # Ergo 6.0.8 widens the signed ZigZag Int to a Long before writing VLQ.
    # Match SELF.bytes even when bit 31 of the ZigZag value is set.
    encoded = _int(deadline, 1, 2**31 - 1) << 1
    if encoded >= 2**31:
        encoded += 2**64 - 2**32
    return {
        "R4": sigma_coll_byte(b"".join(keys)), "R5": sigma_group_element(refund_pk),
        "R6": "04" + vlq_encode(encoded).hex(),
        "R7": sigma_coll_byte(blake2b256(claim_script) + blake2b256(refund_script)),
        "R8": sigma_coll_byte(_fixed(terms_hash, 32)), "R9": sigma_coll_byte(_fixed(swap_id, 32)),
    }


def btc_pre_sign(secret: bytes, msg: bytes, point: bytes, *, aux_rand=None) -> bytes:
    """Return r || s_hat. Retry until R = kG + T is even, preserving T's sign."""
    d = _scalar(secret)
    public = encode_point(_mul(d))
    if public[0] == 3:
        d = N - d
    shift = _point(point)
    _fixed(msg, 32)
    aux = secrets.token_bytes(32) if aux_rand is None else _fixed(aux_rand, 32)
    for i in range(256):
        k = hedged_nonce_scalar(_be(d), b"\x02" + public[1:], msg, domain=b"valun/v100/btc83",
                                aux_rand=aux, salt=point + bytes([i]))
        nonce = add(_mul(k), shift)
        if nonce is None or nonce[1] & 1:
            continue
        r = _be(nonce[0])
        s_hat = (k + btc._challenge(r, public[1:], msg) * d) % N
        if s_hat:
            return r + _be(s_hat)
    raise ValueError("exhausted adaptor nonce retries")


def btc_pre_verify(pub: bytes, msg: bytes, point: bytes, pre: bytes) -> bool:
    try:
        _fixed(pre, 64)
        _fixed(msg, 32)
        z = _scalar(pre[32:])
        nonce = btc._lift_x(pre[:32])
        key, shift = btc._lift_x(pub), _point(point)
        e = btc._challenge(pre[:32], pub, msg)
        return nonce != shift and add(_mul(z), shift) == add(nonce, _mul(e, key))
    except ValueError:
        return False


def btc_verify(pub: bytes, msg: bytes, witness: bytes) -> bool:
    """Require the explicit 0x83 suffix, including when extracting."""
    try:
        _fixed(msg, 32)
        _fixed(witness, 65)
        s = _scalar(witness[32:64])
        if witness[-1:] != SINGLE_ACP:
            return False
        key = btc._lift_x(pub)
        nonce = add(_mul(s), _mul(-btc._challenge(witness[:32], pub, msg), key))
        return nonce is not None and not nonce[1] & 1 and nonce[0] == _num(witness[:32])
    except ValueError:
        return False


def btc_complete(pub: bytes, msg: bytes, point: bytes, pre: bytes, t: int) -> bytes:
    _require(btc_pre_verify(pub, msg, point, pre), "invalid BTC pre-signature")
    _secret(t, point)
    s = (_num(pre[32:]) + t) % N
    return pre[:32] + _be(_int(s, 1, N - 1)) + SINGLE_ACP


def btc_extract(pub: bytes, msg: bytes, point: bytes, pre: bytes, witness: bytes) -> int:
    _require(btc_pre_verify(pub, msg, point, pre) and btc_verify(pub, msg, witness)
             and witness[:32] == pre[:32], "invalid BTC transcript")
    t = (_num(witness[32:64]) - _num(pre[32:])) % N
    _secret(t, point)
    return t


def _cand_challenge(keys, msg, first, second) -> bytes:
    _require(type(msg) is bytes and bool(msg), "expected Ergo bytesToSign")
    tree = sigma._fs_cand([frost._leaf(keys[0], first), frost._leaf(keys[1], second)])
    e = blake2b256(tree + msg)[:24]
    _require(any(e), "zero challenge")
    return e


def cand_pre_sign(secrets32: tuple[bytes, bytes], msg: bytes, point: bytes, *, aux_rand=None) -> bytes:
    """Local two-key vectors. Use frost_cand_pre_sign for a shared first key."""
    first, second = secrets32
    xs = (_scalar(first), _scalar(second))
    keys = tuple(encode_point(_mul(x)) for x in xs)
    _keys(keys)
    shift = _point(point)
    aux = secrets.token_bytes(32) if aux_rand is None else _fixed(aux_rand, 32)
    salt = point + b"".join(keys)
    k = [hedged_nonce_scalar(_be(x), keys[i], msg, domain=b"valun/v100/cand",
                             aux_rand=aux, salt=salt + bytes([i])) for i, x in enumerate(xs)]
    e = _cand_challenge(keys, msg, add(_mul(k[0]), shift), _mul(k[1]))
    return e + b"".join(_be(_int((r + _num(e) * x) % N, 1, N - 1)) for r, x in zip(k, xs))


def _cand_verify(keys, msg, proof, shift) -> bool:
    _fixed(proof, 88)
    e = _int(_num(proof[:24]), 1, 2**192 - 1)
    responses = _scalar(proof[24:56]), _scalar(proof[56:])
    _keys(keys)
    nonces = [add(_mul(z), _mul(-e, decode_point(pk))) for pk, z in zip(keys, responses)]
    if None in nonces:
        return False
    return proof[:24] == _cand_challenge(keys, msg, add(nonces[0], shift), nonces[1])


def cand_pre_verify(keys, msg: bytes, point: bytes, pre: bytes) -> bool:
    try:
        return _cand_verify(keys, msg, pre, _point(point))
    except ValueError:
        return False


def cand_verify(keys, msg: bytes, proof: bytes) -> bool:
    try:
        return _cand_verify(keys, msg, proof, None)
    except ValueError:
        return False


def cand_complete(keys, msg: bytes, point: bytes, pre: bytes, t: int) -> bytes:
    _require(cand_pre_verify(keys, msg, point, pre), "invalid CAND pre-response")
    _secret(t, point)
    z = (_num(pre[24:56]) + t) % N
    return pre[:24] + _be(_int(z, 1, N - 1)) + pre[56:]


def cand_extract(keys, msg: bytes, point: bytes, pre: bytes, proof: bytes) -> int:
    _require(cand_pre_verify(keys, msg, point, pre) and cand_verify(keys, msg, proof)
             and pre[:24] == proof[:24] and pre[56:] == proof[56:], "invalid CAND transcript")
    t = (_num(proof[24:56]) - _num(pre[24:56])) % N
    _secret(t, point)
    return t


@dataclass(frozen=True, slots=True)
class FrostCandSigner:
    """One Phase 1 domain. Each signer must have a separate initialized journal."""

    _share: frost.KeyShare = field(repr=False)
    journal: frost.NonceJournal = field(repr=False)

    @property
    def group(self) -> frost.Group:
        return self._share.group

    @property
    def id(self) -> int:
        return self._share.id

    def commit(self, request: frost.Request):
        """Return a public row and a one-use local response function."""
        group, i = self.group, self.id
        request.validate(group)
        _require(request.profile == b"cand" and i in request.pair, "wrong CAND signer")
        _frost_statement(group, request)
        sid = request.sid(group)
        self.journal.lock_parent(request.proposal)
        d, b = secrets.randbelow(N - 1) + 1, secrets.randbelow(N - 1) + 1
        row = frost.Commitment(i, encode_point(_mul(d)), encode_point(_mul(b)))
        self.journal.reserve(sid, row)
        self.journal.publish(sid, row)

        def respond(rows):
            pos = request.pair.index(i)
            _require(type(rows) is tuple and len(rows) == 2 and rows[pos] == row,
                     "changed local commitment")
            rho, _, challenge = _frost_round(group, request, rows)
            self.journal.observe(rows[1 - pos])
            self.journal.consume(sid, row, request.proposal)
            weight = frost.lagrange(request.pair)[i]
            return (d + rho[i] * b + _num(challenge) * weight * self._share.secret) % N

        return row, respond


_FROST_TAG = b"valun/v100/shifted-cand/"


def _frost_statement(group, request):
    # Keep the whole sibling statement, shift and commitment in the binding factors.
    aux = _fixed(request.aux, len(_FROST_TAG) + 99)
    _require(aux.startswith(_FROST_TAG), "foreign CAND request")
    keys = group.key, aux[-66:-33]
    _keys(keys)
    return keys, _point(aux[-99:-66]), _point(aux[-33:])


def _frost_round(group, request, rows):
    keys, shift, sibling = _frost_statement(group, request)
    _require(type(rows) is tuple and tuple(row.id for row in rows) == request.pair,
             "wrong signer pair")
    rho = frost.binding_factors(b"cand", request.sid(group), group.key,
                                request.message, request.aux, rows)
    nonces = [add(_point(r.hiding), _mul(rho[r.id], _point(r.binding))) for r in rows]
    raw = add(*nonces)
    _require(all(rho.values()) and all(nonces) and raw is not None, "degenerate FROST nonce")
    return rho, nonces, _cand_challenge(keys, request.message, add(raw, shift), sibling)


def frost_cand_pre_sign(signers: tuple[FrostCandSigner, FrostCandSigner], proposal: frost.Proposal,
                        msg: bytes, point: bytes, sibling_secret: bytes) -> bytes:
    """Coordinate two shares of P0 and a local P1 without recovering P0's scalar."""
    a, b = signers
    group = a.group
    _require(group == b.group, "foreign group")
    pair = (a.id, b.id)
    weights = frost.lagrange(pair)
    x = _scalar(sibling_secret)
    keys = group.key, encode_point(_mul(x))
    salt = secrets.token_bytes(32)
    statement = _FROST_TAG + _fixed(point, 33) + keys[1]
    k = hedged_nonce_scalar(sibling_secret, keys[1], msg, domain=b"valun/v100/frost-sibling",
                            salt=salt + statement + group.key + bytes(pair))
    request = frost.Request(proposal, b"cand", msg, statement + encode_point(_mul(k)), salt, pair)
    rows, responders = zip(*(signer.commit(request) for signer in signers))
    _, nonces, challenge = _frost_round(group, request, rows)
    e = _num(challenge)
    total = 0
    for i, nonce, respond in zip(pair, nonces, responders):
        partial = _int(respond(rows), 1, N - 1)
        vk = _point(group.verification_keys[i - 1])
        _require(_mul(partial) == add(nonce, _mul(e * weights[i], vk)), "bad FROST partial")
        total += partial
    pre = challenge + _be(total % N) + _be((k + e * x) % N)
    _require(cand_pre_verify(keys, msg, point, pre), "bad aggregate CAND pre-response")
    return pre


@dataclass(frozen=True, slots=True)
class FeeEscalationWatcher:
    """Offline snapshot from the priority monitor, refreshed for every block.

    The monitor must obtain a fresh market quote and replace an unconfirmed
    claim on the next block. Stop if the required rate exceeds the fee budget.
    """

    active: bool
    observed_height: int
    market_sat_vb: int
    previous_sat_vb: int = 0
    bump_sat_vb: int = 1

    def required_rate(self, btc_height: int) -> int:
        _require(self.active is True and _int(self.observed_height, 0, 2**32 - 1) == btc_height,
                 "inactive or stale escalation watcher")
        previous = _int(self.previous_sat_vb, 0, MAX_MONEY)
        bump = _int(self.bump_sat_vb, 1, MAX_MONEY)
        return max(_int(self.market_sat_vb, 1, MAX_MONEY), previous + bump if previous else 0)


@dataclass(frozen=True, slots=True)
class FeeUTXO:
    """Wire-order outpoint, P2TR output key and authenticated funding facts."""

    outpoint: bytes
    amount_sats: int
    output_key: bytes
    confirmations: int
    standalone: bool
    version: int


def validate_claim_fee_and_cutoff(*, fee_sats: int, principal_sats: int, max_fee_sats: int,
                                  min_net_sats: int, btc_height: int, funding_height: int,
                                  safety_margin: int, fee_utxo: FeeUTXO,
                                  watcher: FeeEscalationWatcher) -> None:
    for value in (principal_sats, max_fee_sats, min_net_sats, fee_sats):
        _int(value, 0, MAX_MONEY)
    _require(fee_sats <= min(max_fee_sats, principal_sats - min_net_sats), "fee cap or net floor")
    _int(safety_margin, 1, CSV_BLOCKS)
    _int(funding_height, 0, 2**32 - 1)
    _int(btc_height, 0, 2**32 - 1)
    _require(funding_height <= btc_height <= funding_height + CSV_BLOCKS - safety_margin,
             "outside safe claim window")
    _require(type(fee_utxo) is FeeUTXO and fee_utxo.standalone is True
             and type(fee_utxo.version) is int and fee_utxo.version == 3,
             "standalone v3 fee funding required")
    _int(fee_utxo.confirmations, 1, 2**32 - 1)
    _fixed(fee_utxo.outpoint, 36)
    btc._lift_x(fee_utxo.output_key)
    _int(fee_utxo.amount_sats, fee_sats + 330, MAX_MONEY - principal_sats)
    _require(type(watcher) is FeeEscalationWatcher
             and fee_sats >= watcher.required_rate(btc_height) * CLAIM_VBYTES,
             "missing watcher or insufficient priority fee")


def _le(n: int, width: int = 4) -> bytes:
    return n.to_bytes(width, "little")


def _compact(data: bytes) -> bytes:
    # Every element in this fixed profile fits a single CompactSize byte.
    return bytes([_int(len(data), 0, 252)]) + data


def _tapleaf(script: bytes) -> bytes:
    return btc.tagged_hash("TapLeaf", b"\xc0" + _compact(script))


NUMS = _sha(b"\x04" + _be(G[0]) + _be(G[1]))
_HEADER = _le(3) + _le(0)  # nVersion and nLockTime in SigMsg order


def _output(amount: int, key: bytes) -> bytes:
    return _le(_int(amount, 330, MAX_MONEY), 8) + _compact(btc.p2tr_scriptpubkey(key))


@dataclass(frozen=True, slots=True)
class _Input:
    outpoint: bytes
    amount: int
    script: bytes
    sequence: int = CLAIM_SEQUENCE


@dataclass(frozen=True, slots=True)
class TaprootVault:
    """Two c0 leaves. Supply the 36-byte funding outpoint in wire order."""

    x: bytes
    y: bytes
    z: bytes
    outpoint: bytes
    principal_sats: int
    claim_script: bytes = field(init=False)
    refund_script: bytes = field(init=False)
    claim_control: bytes = field(init=False)
    refund_control: bytes = field(init=False)
    script_pubkey: bytes = field(init=False)
    payout: bytes = field(init=False)

    def __post_init__(self):
        _fixed(self.outpoint, 36)
        for key in (self.x, self.y, self.z):
            btc._lift_x(_fixed(key, 32))
        _require(self.x != self.y, "duplicate claim keys")
        claim = _compact(self.x) + b"\xad" + _compact(self.y) + b"\xac"
        refund = b"\x01\x24\xb2\x75" + _compact(self.z) + b"\xac"
        leaves = (_tapleaf(claim), _tapleaf(refund))
        root = btc.tagged_hash("TapBranch", b"".join(sorted(leaves)))
        parity, output_key = btc.taproot_tweak_pubkey(NUMS, root)
        prefix = bytes([0xC0 | parity]) + NUMS
        object.__setattr__(self, "claim_script", claim)
        object.__setattr__(self, "refund_script", refund)
        object.__setattr__(self, "claim_control", prefix + leaves[1])
        object.__setattr__(self, "refund_control", prefix + leaves[0])
        object.__setattr__(self, "script_pubkey", btc.p2tr_scriptpubkey(output_key))
        object.__setattr__(self, "payout", _output(self.principal_sats, btc.taproot_tweak_pubkey(self.y)[1]))

    @property
    def coin(self) -> _Input:
        return _Input(self.outpoint, self.principal_sats, self.script_pubkey)

    def claim_sighash(self, *, input_index=0, output_index=0) -> bytes:
        _pin_slots(input_index, output_index)
        return _sighash((self.coin,), (self.payout,), 0, self.claim_script, single=True)


def _pin_slots(input_index, output_index):
    # SINGLE|ANYONECANPAY alone allows moving both members of the pair.
    if any(type(i) is not int or i != 0 for i in (input_index, output_index)):
        raise SlotAlignmentError("expected input 0 and output 0")


def _sighash(inputs, outputs, index, script=None, *, single=False):
    """BIP341/342 epoch 0, no annex or OP_CODESEPARATOR."""
    msg = (SINGLE_ACP if single else b"\x00") + _HEADER
    if single:
        _pin_slots(index, index)
        coin = inputs[0]
        msg += (b"\x02" + coin.outpoint + _le(coin.amount, 8) + _compact(coin.script)
                + _le(coin.sequence) + _sha(outputs[0]))
    else:
        msg += _sha(b"".join(c.outpoint for c in inputs))
        msg += _sha(b"".join(_le(c.amount, 8) for c in inputs))
        msg += _sha(b"".join(_compact(c.script) for c in inputs))
        msg += _sha(b"".join(_le(c.sequence) for c in inputs))
        msg += _sha(b"".join(outputs)) + bytes([2 if script else 0]) + _le(index)
    if script:
        msg += _tapleaf(script) + b"\x00\xff\xff\xff\xff"
    return btc.tagged_hash("TapSighash", b"\x00" + msg)


@dataclass(frozen=True, slots=True)
class SignedSpend:
    wire: bytes
    weight_wu: int
    fee_sats: int

    @property
    def vbytes(self) -> int:
        return (self.weight_wu + 3) // 4


def _serialize(inputs, outputs, stacks, fee_sats):
    body = (bytes([len(inputs)]) + b"".join(c.outpoint + b"\x00" + _le(c.sequence) for c in inputs)
            + bytes([len(outputs)]) + b"".join(outputs))
    witness = b"".join(bytes([len(stack)]) + b"".join(map(_compact, stack)) for stack in stacks)
    raw = _le(3) + b"\x00\x01" + body + witness + _le(0)
    return SignedSpend(raw, 3 * (8 + len(body)) + len(raw), fee_sats)


def build_claim(vault: TaprootVault, x_witness: bytes, y_secret: bytes, fee_utxo: FeeUTXO,
                fee_secret: bytes, *, rate_sat_vb: int, btc_height: int, funding_height: int,
                safety_margin: int, max_fee_sats: int, min_net_sats: int, watcher: FeeEscalationWatcher,
                input_index=0, output_index=0, network="offline", readiness_attestation=None) -> SignedSpend:
    """Sign Y and fee input at market rate. Fee change returns to the same output key.

    fee_secret is the output scalar (already tweaked for a BIP86 wallet).
    X supplies either a completed adaptor or a direct signature using extracted t.
    """
    assert_btc_network_allowed(network, readiness_attestation)
    _pin_slots(input_index, output_index)
    fee = _int(rate_sat_vb, 1, MAX_MONEY) * CLAIM_VBYTES
    validate_claim_fee_and_cutoff(
        fee_sats=fee, principal_sats=vault.principal_sats, max_fee_sats=max_fee_sats,
        min_net_sats=min_net_sats, btc_height=btc_height, funding_height=funding_height,
        safety_margin=safety_margin, fee_utxo=fee_utxo, watcher=watcher,
    )
    _require(fee_utxo.outpoint != vault.outpoint, "duplicate input")
    sponsor = _Input(fee_utxo.outpoint, fee_utxo.amount_sats, btc.p2tr_scriptpubkey(fee_utxo.output_key))
    inputs = vault.coin, sponsor
    outputs = vault.payout, _output(sponsor.amount - fee, fee_utxo.output_key)
    msg = _sighash(inputs, outputs, 0, vault.claim_script, single=True)
    _require(msg == vault.claim_sighash() and btc_verify(vault.x, msg, x_witness), "invalid X witness")
    _require(btc.bip340_pubkey(y_secret) == vault.y
             and btc.bip340_pubkey(fee_secret) == fee_utxo.output_key, "wrong signing key")
    y_sig = btc.bip340_sign(y_secret, _sighash(inputs, outputs, 0, vault.claim_script))
    fee_sig = btc.bip340_sign(fee_secret, _sighash(inputs, outputs, 1))
    stacks = ((y_sig, x_witness, vault.claim_script, vault.claim_control), (fee_sig,))
    spend = _serialize(inputs, outputs, stacks, fee)
    _require(spend.weight_wu == 1047 and spend.vbytes == CLAIM_VBYTES, "claim size changed")
    return spend


def build_refund(vault: TaprootVault, z_secret: bytes, *, rate_sat_vb: int,
                 network="offline", readiness_attestation=None) -> SignedSpend:
    """Construct a relative-timeout spend. Consensus enforces the 36-block delay."""
    assert_btc_network_allowed(network, readiness_attestation)
    _require(btc.bip340_pubkey(z_secret) == vault.z, "wrong refund key")
    fee = _int(rate_sat_vb, 1, MAX_MONEY) * 138
    inputs = (_Input(vault.outpoint, vault.principal_sats, vault.script_pubkey, CSV_BLOCKS),)
    outputs = (_output(vault.principal_sats - fee, btc.taproot_tweak_pubkey(vault.z)[1]),)
    sig = btc.bip340_sign(z_secret, _sighash(inputs, outputs, 0, vault.refund_script))
    spend = _serialize(inputs, outputs, ((sig, vault.refund_script, vault.refund_control),), fee)
    _require(spend.weight_wu == 549 and spend.vbytes == 138, "refund size changed")
    return spend
