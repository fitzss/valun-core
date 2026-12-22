"""Offline Phase 5 Taproot and Ergo adaptor transcripts.

These variable-time primitives have no wallet, broadcast or chain lookup.
Authenticate funding terms (including R8/R9), observed heights, fee coins and
watcher state independently. Publishing a completed witness reveals t even
if the transaction never confirms. Never reuse a signing key between rails.
"""
from __future__ import annotations

import json
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from hashlib import sha256
from importlib.resources import files
from threading import RLock
from time import time_ns
from typing import Protocol

from . import ergo_sigma_prover as sigma
from . import frost_threshold as frost
from . import taproot as btc
from .cbor import blake2b256
from .ergo_tx import sigma_coll_byte, sigma_group_element, vlq_encode
from .frost_threshold import _mul, schnorr_sign
from .monetary_equilibrium import (
    DEFAULT_BTC_ESCALATION_CUTOFF_OFFSET,
    DEFAULT_BTC_SAFETY_MARGIN_BLOCKS,
    DEFAULT_EQUILIBRIUM_POLICY,
    MIN_TRUC_V3_FEE_UTXO_SATS,
    MonetaryEquilibriumPolicy,
    TRUC_V3_400_SAT_VB_CLIFF_SATS,
    validate_truc_v3_fee_utxo_policy,
)
from .schnorr import G, N, _point_add as add, decode_point, encode_point, hedged_nonce_scalar

V100_MAX_LOCKED_TOKENS = 31
CSV_BLOCKS = 36
CSV_MEMPOOL_ELIGIBLE_DELTA = CSV_BLOCKS - 1
CLAIM_SEQUENCE = 0xFFFFFFFD
TRUC_MAX_ROOT_VBYTES = 10_000
TRUC_MAX_CHILD_VBYTES = 1_000
TRUC_MAX_ANCESTOR_COUNT = 2  # Includes the transaction itself.
CLAIM_VBYTES_2OUT = 262
CLAIM_VBYTES_1OUT = 219
CLAIM_WEIGHT_2OUT = 1047
CLAIM_WEIGHT_1OUT = 875
CLAIM_VBYTES = CLAIM_VBYTES_2OUT  # Original two-output profile.
DEFAULT_INCREMENTAL_RELAY_SAT_VB = 1
P2TR_DUST_SATS = 330
P2A_SCRIPT_PUBKEY = bytes.fromhex("51024e73")
P2A_DUST_SATS = 240
MAX_MONEY = 21_000_000 * 100_000_000
SINGLE_ACP = b"\x83"
TREE_DIGEST = "3dd272d93833a64a8254b930a5650299a9b4161883a5b25bce5ca15ee96250c7"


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
             == "0224e84fa4d6061e8c45d3bef10344c367b9f54b59f6cbad321d027d3ac8980d"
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
        lhs = add(_mul(z), shift)
        rhs = add(nonce, _mul(e, key))
        return nonce != shift and lhs is not None and rhs is not None and lhs == rhs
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


def fetch_confirmed_tx_rpc_params(txid: str, blockhash: str | None) -> list:
    """Build getrawtransaction arguments that also work without txindex."""
    for name, value in (("txid", txid), ("blockhash", blockhash)):
        _require(type(value) is str and re.fullmatch(r"[0-9a-fA-F]{64}", value) is not None,
                 f"expected 64-hex {name}")
    return [txid, True, blockhash]


def extract_adaptor_from_rpc_tx(rpc_tx: dict, pub: bytes, msg: bytes, point: bytes, pre: bytes) -> int:
    """Verify the slot-zero transcript from verbose getrawtransaction or getblock verbosity 2."""
    _require(type(rpc_tx) is dict, "expected RPC transaction")
    vin = rpc_tx.get("vin")
    _require(type(vin) is list and len(vin) > 0 and type(vin[0]) is dict, "missing RPC input 0")
    stack = vin[0].get("txinwitness")
    _require(type(stack) is list and len(stack) >= 2 and type(stack[1]) is str
             and re.fullmatch(r"[0-9a-fA-F]{128}83", stack[1]) is not None,
             "expected 65-byte 0x83 witness at input 0")
    return btc_extract(pub, msg, point, pre, bytes.fromhex(stack[1]))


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


class FaFrostCandEndpoint(Protocol):
    @property
    def group(self) -> frost.Group: ...
    @property
    def id(self) -> int: ...
    def commit(self, request: frost.Request) -> frost.Commitment: ...
    def observe(self, request: frost.Request, row: frost.Commitment) -> None: ...
    def respond(self, request: frost.Request, rows: frost.Rows) -> int: ...
    def abort(self, request: frost.Request) -> None: ...


FrostCandEndpoint = FaFrostCandEndpoint


class FaFrostCandSigner:
    """One Phase 1 domain participating in pairwise-masked FaFROST shifted CAND pre-signing.

    Mirrors `frost_threshold.Signer`: hedged nonces, identity-signed Round-1 rows,
    mandatory 3rd-replica observation, bounded pending RAM, thread lock, abort wipe,
    Round-2 pairwise share masking (+/- mu_{a,b}(sid)) when DKG blinding keys are present,
    pair-and-statement-bound AuthenticatedShare signatures, and 2-round Chaum-Pedersen
    DLEQ Identifiable Abort (`ia_commit` -> `ia_reveal`).
    """

    def __init__(self, share: frost.KeyShare, journal: frost.NonceJournal,
                 identity_secret: int | bytes):
        self.group, self.id = share.group, share.id
        identity = (
            _int(identity_secret, 1, N - 1)
            if type(identity_secret) is int
            else _scalar(identity_secret)
        )
        _require(encode_point(_mul(identity)) == self.group.context.roster[self.id - 1].identity_key,
                 "wrong identity secret")
        self._identity_secret = _be(identity)
        self._share = share
        self._blinding_secret = share.blinding_secret
        self._pairwise_keys = dict(share.pairwise_keys)
        self._pairwise_points = dict(share.pairwise_points)
        self.journal = journal
        self._pending: dict[bytes, tuple[frost.Request, frost.Commitment, int, int]] = {}
        self._peers: dict[bytes, frost.Commitment] = {}
        self._recent_sessions: dict[bytes, tuple[frost.Request, frost.Rows]] = {}
        self._ia_openings: dict[bytes, frost.IAMaskOpening] = {}
        self._lock = RLock()

    def __repr__(self) -> str:
        return f"FaFrostCandSigner(id={self.id})"

    def sign_commitment_row(self, sid: bytes, row: frost.Commitment) -> frost.Commitment:
        sig = schnorr_sign(frost._row_message(self.group.context.digest, sid, row), self._identity_secret)
        return replace(row, signature=sig)

    def sign_share_value(self, request: frost.Request, value: int) -> frost.AuthenticatedShare:
        v = int(value) % N
        sid = request.sid(self.group)
        sig = schnorr_sign(
            frost._resp_message(
                self.group.context.digest, sid, request.pair, request.profile, request.aux, self.id, v
            ),
            self._identity_secret,
        )
        return frost.AuthenticatedShare(v, signer_id=self.id, sid=sid, signature=sig)

    def sign_ia_seal_bytes(self, sid: bytes, seal32: bytes) -> bytes:
        return schnorr_sign(
            frost._ia_seal_message(self.group.context.digest, sid, self.id, seal32),
            self._identity_secret,
        )

    def sign_ia_opening(self, opening: frost.IAMaskOpening) -> frost.IAMaskOpening:
        sig = schnorr_sign(
            frost._ia_opening_sig_message(self.group.context.digest, opening),
            self._identity_secret,
        )
        return replace(opening, signature=sig)

    def sign_accusation(self, sid: bytes, accused_row: frost.Commitment) -> bytes:
        return schnorr_sign(
            frost._accusation_message(self.group.context.digest, sid, accused_row.id, accused_row),
            self._identity_secret,
        )

    def commit(self, request: frost.Request) -> frost.Commitment:
        """Reserve/publish a hedged, identity-signed Round-1 commitment."""
        group, i = self.group, self.id
        request.validate(group)
        _require(request.profile == b"cand" and i in request.pair, "wrong CAND signer")
        _frost_statement(group, request)
        sid = request.sid(group)
        with self._lock:
            _require(len(self._pending) < frost.MAX_PENDING_SESSIONS, "pending session limit")
            self.journal.lock_parent(request.proposal, profile=b"cand")
            d = hedged_nonce_scalar(_be(self._share.secret), group.verification_keys[i - 1], sid,
                                    domain=b"valun/v100/frost-cand/d/1", salt=request.salt)
            b = hedged_nonce_scalar(_be(self._share.secret), group.verification_keys[i - 1], sid,
                                    domain=b"valun/v100/frost-cand/b/1", salt=request.salt)
            row = self.sign_commitment_row(sid, frost.Commitment(i, encode_point(_mul(d)), encode_point(_mul(b))))
            digest = group.context.digest
            _require(frost._authenticated(group, sid, row), "invalid local commitment signature")
            self.journal.reserve(sid, row)
            self.journal.publish(sid, row, context=digest)
            self._pending[sid] = (request, row, d, b)
        return row

    def observe(self, request: frost.Request, row: frost.Commitment) -> None:
        """Record any peer commitment (including when acting as the 3rd non-signing replica)."""
        group = self.group
        request.validate(group)
        _require(request.profile == b"cand", "wrong CAND profile")
        _frost_statement(group, request)
        sid = request.sid(group)
        _require(frost._authenticated(group, sid, row), "invalid commitment signature")
        _require(row.id != self.id and row.id in request.pair, "wrong peer")
        with self._lock:
            if self.id in request.pair:
                _require(sid in self._pending and self._pending[sid][0] == request
                         and sid not in self._peers, "unexpected peer broadcast")
            try:
                self.journal.observe(sid, row, context=group.context.digest)
            except frost.NonceReuse as exc:
                acc_sig = self.sign_accusation(sid, row)
                raise frost.NonceReuse(
                    str(exc),
                    exc.proof,
                    accuser_id=self.id,
                    accusation_signature=acc_sig,
                ) from exc
            if self.id in request.pair:
                self._peers[sid] = row

    def abort(self, request: frost.Request) -> None:
        with self._lock:
            sid = request.sid(self.group)
            self._pending.pop(sid, None)
            self._peers.pop(sid, None)

    def respond(self, request: frost.Request, rows: frost.Rows) -> frost.AuthenticatedShare:
        sid = request.sid(self.group)
        with self._lock:
            pending = self._pending.pop(sid, None)
            peer = self._peers.pop(sid, None)
        if pending is None:
            raise ValueError("no live nonce")
        original, row, d, b = pending
        pos = original.pair.index(self.id)
        _require(original == request and type(rows) is tuple and len(rows) == 2 and rows[pos] == row,
                 "changed local commitment")
        _require(peer == rows[1 - pos], "missing or changed peer commitment")
        rho, _, challenge = _frost_round(self.group, original, rows)
        self.journal.consume(sid, row, request.proposal)
        with self._lock:
            if len(self._recent_sessions) >= frost.MAX_RECENT_IA_SESSIONS:
                oldest = next(iter(self._recent_sessions))
                self._recent_sessions.pop(oldest, None)
                self._ia_openings.pop(oldest, None)
            self._recent_sessions[sid] = (original, rows)
        e_int = _num(challenge)
        weight = frost.lagrange(original.pair)[self.id]
        raw_z = (d + rho[self.id] * b + e_int * weight * self._share.secret) % N
        peer_id = original.pair[1 - pos]
        if peer_id in self._pairwise_keys:
            mu = frost.pairwise_mask_scalar(self._pairwise_keys[peer_id], sid, e_int, rows)
            masked_z = (raw_z + mu) % N if pos == 0 else (raw_z - mu) % N
        else:
            masked_z = raw_z
        return self.sign_share_value(original, masked_z)

    def _validate_ia_challenge(self, challenge: frost.IAChallenge) -> tuple[int, frost.Session]:
        _require(self._blinding_secret is not None and bool(self.group.blinding_keys),
                 "IA blinding keys unavailable")
        sid = challenge.sid
        with self._lock:
            recorded = self._recent_sessions.get(sid)
        _require(recorded is not None, "unknown or expired session for IA")
        rec_req, rec_rows = recorded
        _require(rec_req == challenge.request and rec_rows == challenge.rows, "IA transcript mismatch")
        a_id, b_id = rec_req.pair
        _require(self.id in (a_id, b_id), "signer not in IA pair")
        _require(
            frost.verify_share_signature(self.group, rec_req, a_id, challenge.share_a, challenge.sig_a)
            and frost.verify_share_signature(self.group, rec_req, b_id, challenge.share_b, challenge.sig_b),
            "IA requires pair-bound identity-authenticated Round-2 shares",
        )
        session = frost.Session(self.group, rec_req, rec_rows)
        total = (challenge.share_a + challenge.share_b) % N
        _require(not session.verify_aggregate_scalar(total), "refusing IA opening on valid aggregate signature")
        peer_id = b_id if self.id == a_id else a_id
        return peer_id, session

    def ia_commit(self, challenge: frost.IAChallenge) -> frost.IASeal:
        """IA Round 1: Verify failed shifted-CAND aggregate and commit Chaum-Pedersen DLEQ mask opening."""
        peer_id, _ = self._validate_ia_challenge(challenge)
        sid = challenge.sid
        assert self._blinding_secret is not None
        u_i = self._blinding_secret
        u_i_pub = self.group.blinding_keys[self.id - 1]
        u_p_pub = self.group.blinding_keys[peer_id - 1]
        u_p_pt = decode_point(u_p_pub)
        shared_pt33 = self._pairwise_points[peer_id]

        w = hedged_nonce_scalar(
            _be(u_i), u_i_pub, sid, domain=b"valun/fafrost/cand-ia-dleq/1",
            salt=bytes([self.id, peer_id]),
        )
        t1_33 = encode_point(_mul(w))
        t2_33 = encode_point(_mul(w, u_p_pt))
        c = frost._ia_dleq_challenge(
            self.group.context.digest, sid, self.id, peer_id,
            u_i_pub, u_p_pub, shared_pt33, t1_33, t2_33,
        )
        _require(c != 0, "zero IA DLEQ challenge")
        s_dleq = (w + c * u_i) % N
        opening = self.sign_ia_opening(
            frost.IAMaskOpening(
                opener_id=self.id,
                peer_id=peer_id,
                sid=sid,
                shared_point=shared_pt33,
                dleq_t1=t1_33,
                dleq_t2=t2_33,
                dleq_s=s_dleq,
            )
        )
        _require(frost.verify_ia_mask_opening(self.group, opening), "local IA DLEQ self-check failed")
        seal32 = frost._ia_seal_hash(sid, opening.body())
        with self._lock:
            self._ia_openings[sid] = opening
        return frost.IASeal(
            opener_id=self.id,
            sid=sid,
            seal=seal32,
            signature=self.sign_ia_seal_bytes(sid, seal32),
        )

    def ia_reveal(self, challenge: frost.IAChallenge, seals: Mapping[int, frost.IASeal]) -> frost.IAMaskOpening:
        """IA Round 2: Reveal DLEQ-certified shared blinding point K_{a,b}."""
        self._validate_ia_challenge(challenge)
        with self._lock:
            opening = self._ia_openings.get(challenge.sid)
        _require(opening is not None, "missing IA Round-1 commitment")
        return opening


FrostCandSigner = FaFrostCandSigner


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
    shifted = None if raw is None else add(raw, shift)
    if not (all(rho.values()) and all(nonces) and raw is not None and shifted is not None):
        raise frost.DegenerateNonceError("degenerate FROST nonce")
    return rho, nonces, _cand_challenge(keys, request.message, shifted, sibling)


class FaFrostCandCoordinator:
    """3-domain FaFROST coordinator for shifted CAND pre-signing with 3rd-replica observe & 2-round IA."""

    def __init__(self, endpoints: Sequence[FaFrostCandEndpoint]):
        self._members = {s.id: s for s in endpoints}
        _require(len(endpoints) == 3 and set(self._members) == set(frost.IDS), "incomplete signer roster")
        self.group = self._members[1].group
        _require(all(s.group == self.group for s in endpoints), "inconsistent DKG")
        self._excluded: set[int] = set()
        self._certificates: list[frost.TraitorFraudCertificate] = []
        self._transport_faults: list[frost.TransportFault] = []
        self._ia_runs = 0
        self._lock = RLock()

    def quarantine(self, i: int) -> None:
        _int(i, 1, 3)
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
    def fraud_certificates(self) -> tuple[frost.TraitorFraudCertificate, ...]:
        with self._lock:
            return tuple(self._certificates)

    @property
    def transport_faults(self) -> tuple[frost.TransportFault, ...]:
        with self._lock:
            return tuple(self._transport_faults)

    def _record_fault(self, cert: frost.TraitorFraudCertificate, reason: str) -> None:
        _require(frost.verify_traitor_fraud_certificate(self.group, cert), "unverifiable fraud certificate")
        with self._lock:
            self._certificates.append(cert)
            self._excluded.add(cert.traitor_id)
        raise frost.DomainFault(cert.traitor_id, reason, cert)

    def _record_transport_fault(
        self,
        kind: frost.TraitorKind,
        domain_id: int,
        sid: bytes,
        req: frost.Request,
        reason: str,
        *,
        stage: str = "",
    ) -> None:
        fault = frost.TransportFault(
            kind=kind, domain_id=domain_id, sid=sid, request=req, reason=reason, stage=stage
        )
        with self._lock:
            self._transport_faults.append(fault)
            self._excluded.add(domain_id)
        raise frost.DomainFault(domain_id, reason)

    def _commit(self, i: int, req: frost.Request) -> frost.Commitment:
        sid = req.sid(self.group)
        try:
            row = self._members[i].commit(req)
        except TimeoutError as exc:
            self._record_transport_fault(
                frost.TraitorKind.SILENT_WITHHOLD, i, sid, req, "commitment timeout", stage="round1_commit"
            )
            raise AssertionError("unreachable") from exc
        except frost.NonceReuse as exc:
            if (
                exc.proof is not None
                and exc.proof.offender_id == i
                and frost.verify_replay_fraud_proof(self.group, exc.proof)
            ):
                self._record_fault(
                    frost.TraitorFraudCertificate(
                        kind=frost.TraitorKind.NONCE_REPLAY_SPLICE,
                        traitor_id=i,
                        sid=sid,
                        request=req,
                        replay_proof=exc.proof,
                        stage="round1_commit",
                    ),
                    "local replay detected",
                )
            self._record_transport_fault(
                frost.TraitorKind.INVALID_COMMITMENT,
                i,
                sid,
                req,
                "commitment unavailable or reused",
                stage="round1_commit",
            )
        if (type(row) is not frost.Commitment or row.id != i
                or not frost._authenticated(self.group, sid, row)):
            self._record_transport_fault(
                frost.TraitorKind.INVALID_COMMITMENT, i, sid, req, "invalid commitment", stage="round1_commit"
            )
        return row

    def run_identifiable_abort(
        self,
        session: frost.Session,
        z_a: frost.AuthenticatedShare,
        z_b: frost.AuthenticatedShare,
    ) -> frost.TraitorFraudCertificate:
        """Execute 2-Round Post-Failure Identifiable Abort (IA) on a failed shifted-CAND pre-sign."""
        with self._lock:
            self._ia_runs += 1
        req = session.request
        sid = req.sid(self.group)
        a_id, b_id = req.pair
        challenge = frost.IAChallenge(
            sid=sid,
            request=req,
            rows=session.rows,
            share_a=int(z_a),
            sig_a=z_a.signature,
            share_b=int(z_b),
            sig_b=z_b.signature,
        )

        seals: dict[int, frost.IASeal] = {}
        forged_seals: dict[int, frost.IASeal] = {}
        for i in (a_id, b_id):
            member = self._members[i]
            if not hasattr(member, "ia_commit"):
                continue
            try:
                seal_i = member.ia_commit(challenge)  # type: ignore[attr-defined]
                if frost.verify_ia_seal(self.group, seal_i) and seal_i.opener_id == i and seal_i.sid == sid:
                    seals[i] = seal_i
                elif type(seal_i) is frost.IASeal:
                    forged_seals[i] = seal_i
            except (TimeoutError, ValueError):
                continue

        valid_openings: dict[int, frost.IAMaskOpening] = {}
        forged_openings: dict[int, frost.IAMaskOpening] = {}
        for i in (a_id, b_id):
            member = self._members[i]
            if not hasattr(member, "ia_reveal"):
                continue
            try:
                op_i = member.ia_reveal(challenge, seals)  # type: ignore[attr-defined]
                expected_seal = seals[i].seal if i in seals else None
                if (
                    frost.verify_ia_mask_opening(self.group, op_i, expected_seal=expected_seal)
                    and op_i.opener_id == i
                    and op_i.sid == sid
                    and {op_i.opener_id, op_i.peer_id} == {a_id, b_id}
                ):
                    valid_openings[i] = op_i
                elif type(op_i) is frost.IAMaskOpening:
                    forged_openings[i] = op_i
            except (TimeoutError, ValueError):
                continue

        _require(bool(valid_openings), "IA failed: no honest DLEQ mask opening received (f >= 2 corrupted)")
        certified_opening = next(iter(valid_openings.values()))
        pw_key = frost.derive_pairwise_blinding_key(
            self.group.context.digest, a_id, b_id, certified_opening.shared_point
        )
        mu = frost.pairwise_mask_scalar(pw_key, sid, session.challenge, session.rows)

        shares_by_id = {a_id: (int(z_a), z_a.signature), b_id: (int(z_b), z_b.signature)}
        for i in (a_id, b_id):
            val_i, sig_i = shares_by_id[i]
            if _mul(val_i) != session.expected_masked_point(i, mu):
                peer_id = b_id if i == a_id else a_id
                val_p, sig_p = shares_by_id[peer_id]
                kind = (
                    frost.TraitorKind.FORGED_PAIRWISE_MASK
                    if (i in forged_openings or i in forged_seals)
                    else frost.TraitorKind.BAD_MASKED_SHARE
                )
                cert = frost.TraitorFraudCertificate(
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
                _require(
                    frost.verify_traitor_fraud_certificate(self.group, cert),
                    "internal IA certificate verification failed",
                )
                return cert
        raise ValueError("IA invariant violation: aggregate failed yet both masked shares matched")

    def pre_sign(self, proposal: frost.Proposal, msg: bytes, point: bytes,
                 sibling_secret: bytes, *, pair: frost.Pair = (1, 2)) -> bytes:
        frost.lagrange(pair)
        group = self.group
        x = _scalar(sibling_secret)
        keys = group.key, encode_point(_mul(x))
        statement = _FROST_TAG + _fixed(point, 33) + keys[1]
        for _ in range(256):
            excluded = self.quarantined
            healthy = [i for i in frost.IDS if i not in excluded]
            _require(len(healthy) >= 2, "insufficient healthy domains")
            active = pair if excluded.isdisjoint(pair) else (healthy[0], healthy[1])
            salt = blake2b256(
                b"valun/v100/cand-attempt/" + secrets.token_bytes(32)
                + time_ns().to_bytes(8, "big") + next(frost._ATTEMPTS).to_bytes(8, "big")
                + group.context.digest + group.key + bytes(active) + proposal.wire()
            )
            k = hedged_nonce_scalar(sibling_secret, keys[1], msg, domain=b"valun/v100/frost-sibling",
                                    salt=salt + statement + group.key + bytes(active))
            req = frost.Request(proposal, b"cand", msg, statement + encode_point(_mul(k)), salt, active)
            req.validate(group)
            try:
                result = self._attempt(req, keys, point, x, k)
            except frost.DomainFault as exc:
                self.quarantine(exc.domain)
                continue
            finally:
                for i in active:
                    try:
                        self._members[i].abort(req)
                    except TimeoutError:
                        self.quarantine(i)
            if result is not None:
                return result
        raise ValueError("signing retry limit")

    def _attempt(self, req: frost.Request, keys: tuple[bytes, bytes], point: bytes,
                 x: int, k: int) -> bytes | None:
        a, b = req.pair
        sid = req.sid(self.group)
        rows = (self._commit(a, req), self._commit(b, req))
        # Broadcast to EVERY healthy replica including the 3rd non-signing observer.
        for row in rows:
            for i, member in self._members.items():
                if i == row.id or i in self.quarantined:
                    continue
                try:
                    member.observe(req, row)
                except frost.NonceReuse as exc:
                    if (exc.proof is not None and frost.verify_replay_fraud_proof(self.group, exc.proof)
                            and exc.proof.offender_id == row.id):
                        self._record_fault(
                            frost.TraitorFraudCertificate(
                                kind=frost.TraitorKind.NONCE_REPLAY_SPLICE,
                                traitor_id=row.id,
                                sid=sid,
                                request=req,
                                replay_proof=exc.proof,
                                stage="round1_observe",
                            ),
                            "peer detected replay",
                        )
                    cert = frost.TraitorFraudCertificate(
                        kind=frost.TraitorKind.FALSE_ACCUSATION,
                        traitor_id=i,
                        sid=sid,
                        request=req,
                        replay_proof=exc.proof,
                        accused_id=row.id,
                        accused_row=row,
                        accusation_signature=exc.accusation_signature,
                        stage="observer_replay_claim",
                    )
                    if frost.verify_traitor_fraud_certificate(self.group, cert):
                        self._record_fault(cert, "signed false replay accusation")
                    self._record_transport_fault(
                        frost.TraitorKind.FALSE_ACCUSATION,
                        i,
                        sid,
                        req,
                        "unsigned unproven replay accusation",
                        stage="observer_replay_claim",
                    )
                except ValueError as exc:
                    self._record_transport_fault(
                        frost.TraitorKind.FALSE_ACCUSATION,
                        i,
                        sid,
                        req,
                        f"observer rejected valid commitment: {exc}",
                        stage="observer_replay_claim",
                    )
                except TimeoutError:
                    if i in req.pair:
                        self._record_transport_fault(
                            frost.TraitorKind.SILENT_WITHHOLD, i, sid, req, "observer timeout", stage="round1_observe"
                        )
                    with self._lock:
                        self._transport_faults.append(
                            frost.TransportFault(
                                kind=frost.TraitorKind.SILENT_WITHHOLD,
                                domain_id=i,
                                sid=sid,
                                request=req,
                                reason="observer timeout",
                                stage="round1_observe",
                            )
                        )
                        self._excluded.add(i)
                    continue
        _require(self.quarantined.isdisjoint(req.pair), "signer quarantined during session")
        try:
            session = frost.Session(self.group, req, rows)
        except frost.DegenerateNonceError:
            return None
        e = session.challenge
        if e == 0:
            return None
        challenge = e.to_bytes(24, "big")

        raw_resps: list[object] = []
        for i in req.pair:
            try:
                partial = self._members[i].respond(req, rows)
            except TimeoutError as exc:
                self._record_transport_fault(
                    frost.TraitorKind.SILENT_WITHHOLD, i, sid, req, "response timeout", stage="round2_respond"
                )
                raise AssertionError("unreachable") from exc
            raw_resps.append(partial)

        # Fast-path aggregate verification FIRST (zero IA cost on happy path; works for masked & legacy!)
        if all(frost._is_int(r) and 0 <= int(r) < N for r in raw_resps):
            pre_z0 = (int(raw_resps[0]) + int(raw_resps[1])) % N  # type: ignore[arg-type]
            if pre_z0 == 0:
                if _mul(0) == add(decode_point(session.aggregate), _mul(e, decode_point(self.group.key))):
                    return None
            elif session.verify_aggregate_scalar(pre_z0):
                pre_z1 = (k + e * x) % N
                if pre_z1 == 0:
                    return None
                pre = challenge + _be(pre_z0) + _be(pre_z1)
                _require(cand_pre_verify(keys, req.message, point, pre), "bad aggregate CAND pre-response")
                return pre

        # Aggregate check failed!
        if not self.group.blinding_keys:
            for idx, i in enumerate(req.pair):
                r = raw_resps[idx]
                if not frost._is_int(r) or not session.verify_partial(i, int(r)):  # type: ignore[arg-type]
                    self._record_transport_fault(
                        frost.TraitorKind.UNAUTHENTICATED_RESPONSE,
                        i,
                        sid,
                        req,
                        "bad FROST partial",
                        stage="round2_respond",
                    )
            raise ValueError("CAND aggregate mismatch despite valid unmasked partials")

        auth_shares: list[frost.AuthenticatedShare] = []
        for idx, i in enumerate(req.pair):
            r = raw_resps[idx]
            sig = getattr(r, "signature", b"")
            val = int(r) if frost._is_int(r) else None
            if val is None or not frost.verify_share_signature(self.group, req, i, val, sig):
                self._record_transport_fault(
                    frost.TraitorKind.UNAUTHENTICATED_RESPONSE,
                    i,
                    sid,
                    req,
                    "missing or unauthenticated Round-2 CAND response",
                    stage="round2_respond",
                )
            auth_shares.append(frost.AuthenticatedShare(val, signer_id=i, sid=sid, signature=sig))

        cert = self.run_identifiable_abort(session, auth_shares[0], auth_shares[1])
        self._record_fault(cert, f"IA pinned CAND traitor ({cert.kind.value})")
        raise AssertionError("unreachable")


FrostCandCoordinator = FaFrostCandCoordinator


def fafrost_cand_pre_sign(signers: Sequence[FaFrostCandEndpoint] | FaFrostCandCoordinator,
                          proposal: frost.Proposal, msg: bytes, point: bytes,
                          sibling_secret: bytes, *, pair: frost.Pair = (1, 2)) -> bytes:
    """Coordinate a full 3-domain FaFROST roster for P0 and local P1 without recovering P0's scalar."""
    coord = signers if isinstance(signers, FaFrostCandCoordinator) else FaFrostCandCoordinator(signers)
    return coord.pre_sign(proposal, msg, point, sibling_secret, pair=pair)


frost_cand_pre_sign = fafrost_cand_pre_sign


def csv_mempool_eligible_height(funding_height: int) -> int:
    """BIP68 checks the next candidate block, one height ahead of the tip."""
    return _int(funding_height, 0, 2**32 - 1) + CSV_MEMPOOL_ELIGIBLE_DELTA


def validate_truc_package_limits(vbytes: int, *, unconfirmed_parents: int = 0,
                                 unconfirmed_ancestors: int = 0) -> None:
    """Bound a v3 root or its only child. Both counts exclude the new transaction."""
    _int(unconfirmed_parents, 0, 1)
    _int(unconfirmed_ancestors, 0, TRUC_MAX_ANCESTOR_COUNT - 1)
    _require(unconfirmed_parents == 1 or unconfirmed_ancestors == 0, "TRUC ancestor without parent")
    limit = TRUC_MAX_CHILD_VBYTES if unconfirmed_parents else TRUC_MAX_ROOT_VBYTES
    _int(vbytes, 1, limit)


def validate_rbf_replacement_fee(new_fee_sats: int, new_vbytes: int, previous_fee_sats: int, *,
                                 incremental_relay_sat_vb: int = DEFAULT_INCREMENTAL_RELAY_SAT_VB) -> None:
    """Charge incremental relay on the replacement size above all evicted fees."""
    _int(new_fee_sats, 0, MAX_MONEY)
    _int(previous_fee_sats, 0, MAX_MONEY)
    _int(new_vbytes, 1, MAX_MONEY)
    _int(incremental_relay_sat_vb, 1, MAX_MONEY)
    _require(new_fee_sats >= previous_fee_sats + incremental_relay_sat_vb * new_vbytes,
             "insufficient fee for incremental RBF relay")


def validate_p2a_anchor_output(amount_sats: int, *, parent_fee_sats: int,
                               package_1p1c: bool = False) -> None:
    """Only allow sub-dust anchors for zero-fee packages on nodes supporting ephemeral dust."""
    _int(amount_sats, 0, MAX_MONEY)
    _int(parent_fee_sats, 0, MAX_MONEY)
    _require(amount_sats >= P2A_DUST_SATS or (parent_fee_sats == 0 and package_1p1c is True),
             "P2A dust")


@dataclass(frozen=True, slots=True)
class FeeEscalationWatcher:
    """Offline snapshot from the priority monitor, refreshed for every block.

    The monitor must obtain a fresh market quote and replace an unconfirmed
    claim on the next block. Supply total evicted fees in previous_fee_sats
    for replacements, since a change of size can defeat a rate-only bump.
    """

    active: bool
    observed_height: int
    market_sat_vb: int
    previous_sat_vb: int = 0
    bump_sat_vb: int = 1
    previous_fee_sats: int = 0
    incremental_relay_sat_vb: int = DEFAULT_INCREMENTAL_RELAY_SAT_VB

    def required_rate(self, btc_height: int) -> int:
        _require(self.active is True and _int(self.observed_height, 0, 2**32 - 1) == btc_height,
                 "inactive or stale escalation watcher")
        previous = _int(self.previous_sat_vb, 0, MAX_MONEY)
        bump = _int(self.bump_sat_vb, 1, MAX_MONEY)
        _int(self.previous_fee_sats, 0, MAX_MONEY)
        _int(self.incremental_relay_sat_vb, 1, MAX_MONEY)
        return max(_int(self.market_sat_vb, 1, MAX_MONEY), previous + bump if previous else 0)


@dataclass(frozen=True, slots=True)
class FeeUTXO:
    """Authenticated P2TR coin in wire order. Require >= 1 confirmation even for v3."""

    outpoint: bytes
    amount_sats: int
    output_key: bytes
    confirmations: int
    standalone: bool
    version: int


def validate_claim_fee_and_cutoff(*, fee_sats: int | None = None, rate_sat_vb: int | None = None,
                                  principal_sats: int, max_fee_sats: int,
                                  min_net_sats: int, btc_height: int, funding_height: int,
                                  safety_margin: int, fee_utxo: FeeUTXO,
                                  watcher: FeeEscalationWatcher,
                                  allow_below_equilibrium_floor: bool = False) -> int:
    """Return the effective fee. Specify a target rate or validate an exact fee.

    At a target rate, omit uneconomic change and charge the entire fee coin.
    An exact fee must already account for any such omitted change.
    By default enforces Swarm B's TRUC v3 equilibrium policy (`>= 135,000` sats
    standalone FeeUTXO above the 105,130-sat 400 sat/vB cliff and `btc_height <= funding_height + 24`)
    unless `allow_below_equilibrium_floor=True` is explicitly passed.
    """
    _require(type(allow_below_equilibrium_floor) is bool, "allow_below_equilibrium_floor must be a bool")
    for value in (principal_sats, max_fee_sats, min_net_sats):
        _int(value, 0, MAX_MONEY)
    _int(safety_margin, 1, CSV_MEMPOOL_ELIGIBLE_DELTA)
    cutoff = csv_mempool_eligible_height(funding_height) - safety_margin
    _int(btc_height, 0, 2**32 - 1)
    _require(funding_height <= btc_height <= cutoff, "outside safe claim window")
    _require(type(fee_utxo) is FeeUTXO, "missing fee UTXO")
    _require(_int(fee_utxo.confirmations, 0, 2**32 - 1) >= 1,
             "unconfirmed fee UTXO (TRUC v2 violation / sibling-eviction hazard)")
    _require(fee_utxo.standalone is True, "standalone fee funding required")
    _int(fee_utxo.version, 1, 3)
    _fixed(fee_utxo.outpoint, 36)
    btc._lift_x(_fixed(fee_utxo.output_key, 32))
    amount = _int(fee_utxo.amount_sats, 0, MAX_MONEY - principal_sats)
    if not allow_below_equilibrium_floor:
        validate_truc_v3_fee_utxo_policy(
            fee_utxo_sats=amount,
            funding_height=funding_height,
            current_btc_height=btc_height,
        )
    if rate_sat_vb is not None:
        _require(fee_sats is None, "specify a rate or an exact fee")
        two_out_fee = _int(rate_sat_vb, 1, MAX_MONEY) * CLAIM_VBYTES_2OUT
        _require(amount >= rate_sat_vb * CLAIM_VBYTES_1OUT, "insufficient fee input")
        fee_sats = two_out_fee if amount - two_out_fee >= P2TR_DUST_SATS else amount
    else:
        if fee_sats is None:
            raise ValueError("specify a rate or an exact fee")
        _int(fee_sats, 0, MAX_MONEY)
        _require(amount >= fee_sats, "insufficient fee input")
        _require(amount == fee_sats or amount - fee_sats >= P2TR_DUST_SATS, "P2TR dust change")
    vbytes = CLAIM_VBYTES_1OUT if fee_sats == amount else CLAIM_VBYTES_2OUT
    _require(fee_sats <= min(max_fee_sats, principal_sats - min_net_sats), "fee cap or net floor")
    _require(type(watcher) is FeeEscalationWatcher, "missing watcher")
    _require(fee_sats >= watcher.required_rate(btc_height) * vbytes, "insufficient priority fee")
    if watcher.previous_fee_sats > 0:
        validate_rbf_replacement_fee(fee_sats, vbytes, watcher.previous_fee_sats,
                                     incremental_relay_sat_vb=watcher.incremental_relay_sat_vb)
    return fee_sats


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
    return _le(_int(amount, P2TR_DUST_SATS, MAX_MONEY), 8) + _compact(btc.p2tr_scriptpubkey(key))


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
                input_index=0, output_index=0, network="offline", readiness_attestation=None,
                allow_below_equilibrium_floor: bool = False) -> SignedSpend:
    """Sign Y and fee input at market rate. Return non-dust change to the same key.

    With less than 330 sats of change, the fee coin becomes the entire fee.
    fee_secret is the output scalar (already tweaked for a BIP86 wallet).
    X supplies either a completed adaptor or a direct signature using extracted t.
    """
    assert_btc_network_allowed(network, readiness_attestation)
    _pin_slots(input_index, output_index)
    fee = validate_claim_fee_and_cutoff(
        rate_sat_vb=rate_sat_vb, principal_sats=vault.principal_sats, max_fee_sats=max_fee_sats,
        min_net_sats=min_net_sats, btc_height=btc_height, funding_height=funding_height,
        safety_margin=safety_margin, fee_utxo=fee_utxo, watcher=watcher,
        allow_below_equilibrium_floor=allow_below_equilibrium_floor,
    )
    _require(fee_utxo.outpoint != vault.outpoint, "duplicate input")
    sponsor = _Input(fee_utxo.outpoint, fee_utxo.amount_sats, btc.p2tr_scriptpubkey(fee_utxo.output_key))
    inputs = vault.coin, sponsor
    outputs = (vault.payout,)
    expected_size = CLAIM_WEIGHT_1OUT, CLAIM_VBYTES_1OUT
    if sponsor.amount > fee:
        outputs += (_output(sponsor.amount - fee, fee_utxo.output_key),)
        expected_size = CLAIM_WEIGHT_2OUT, CLAIM_VBYTES_2OUT
    msg = _sighash(inputs, outputs, 0, vault.claim_script, single=True)
    _require(msg == vault.claim_sighash() and btc_verify(vault.x, msg, x_witness), "invalid X witness")
    _require(btc.bip340_pubkey(y_secret) == vault.y
             and btc.bip340_pubkey(fee_secret) == fee_utxo.output_key, "wrong signing key")
    y_sig = btc.bip340_sign(y_secret, _sighash(inputs, outputs, 0, vault.claim_script))
    fee_sig = btc.bip340_sign(fee_secret, _sighash(inputs, outputs, 1))
    stacks = ((y_sig, x_witness, vault.claim_script, vault.claim_control), (fee_sig,))
    spend = _serialize(inputs, outputs, stacks, fee)
    _require((spend.weight_wu, spend.vbytes) == expected_size, "claim size changed")
    validate_truc_package_limits(spend.vbytes)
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
    validate_truc_package_limits(spend.vbytes)
    return spend
