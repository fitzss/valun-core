"""Zero-Dependency Universal Surety Kernel Library (`Sidecar Slot 3`, 6 Predicates, FROST 2-of-3, Scorex AVL+, Ergo 6.0.8).

Pure Python standard-library implementation supporting:
  1. secp256k1 point arithmetic (Jacobian fast scalar mul) & ErgoScript-compatible Schnorr (`0 < e, z < 2^255 < N`).
  2. `{GCP_INTEL_TDX, GCP_AMD_SEV_SNP, AWS_NITRO}` 2-of-3 Feldman-DKG FROST threshold signing for
     off-chain `ValunBearerWarrant` (`valun-warrant/1`), L2 state receipts (`valun-tee-state-receipt/2:`),
     and `zkTLS` breach attestations (`zktls/1:`).
  3. Domain-separated `zkTLS` Proxy-Mode Web2/bank-wire subjects and Bitcoin `Ark` VTXO / `BitVM2`
     operator pre-confirmation equivocation signing (`valun-btc-l2-equiv/1:`).
  4. Bit-exact Scorex `BatchAVLProver` (`insert`, `lookup`, `digest`, `generate_proof`).
  5. Ergo 6.0.8 Sigma constant, `ErgoBox`, `ErgoLikeContext`, and unsigned TX serializers.
  6. Offline unmodified `ergo-6.0.8.jar` VM harness + Scala 2.12.20 `WarrantySigned` stateful verifier.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from importlib.resources import files as _pkg_files
from itertools import count as _iter_count
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any
import urllib.error
import urllib.request

from . import frost_threshold as _frost
from .schnorr import _point_mul as _ct_point_mul, hedged_nonce_scalar as _hedged_nonce_scalar

EXPECTED_JAR_SHA256 = "e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346"
SCALA_21220_SHA256 = {
    "scala-compiler": "c88676d75c69721b717ea6c441ece04fff262abab9d210a2936abc2be3731fa2",
    "scala-library": "4d8a8f984cce31a329a24f10b0bf336f042cb62aeb435290a1b20243154cfccb",
    "scala-reflect": "5f1914cdc7a70580ea6038d929ebb25736ecf2234f677e2d47f8a4b2bc81e1fb",
}


def resolve_ergo_jar(ergo_jar: Path | str | None = None) -> Path:
    """Resolve unmodified `ergo-6.0.8.jar` via explicit path, `ERGO_JAR` env var, or standard host locations."""
    if ergo_jar is not None:
        return Path(ergo_jar)
    env_jar = os.environ.get("ERGO_JAR", "").strip()
    if env_jar:
        return Path(env_jar)
    for candidate in (
        Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar"),
        Path("/home/fitzd/ergo-mainnet/ergo-6.0.8.jar"),
        Path.home() / "ergo-mainnet" / "ergo-6.0.8.jar",
        Path("/opt/ergo/ergo-6.0.8.jar"),
        Path("/usr/local/lib/ergo-6.0.8.jar"),
    ):
        if candidate.exists():
            return candidate
    return Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")


def resolve_scala_cache_dir() -> Path | None:
    """Resolve optional local Scala 2.12.20 compiler jar cache (`VALUN_SCALA_DIR` or `~/.cache/valun-scala-2.12.20`)."""
    env_dir = os.environ.get("VALUN_SCALA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    default_dir = Path.home() / ".cache" / "valun-scala-2.12.20"
    if default_dir.is_dir():
        return default_dir
    return None


def load_contract_source(name: str) -> str:
    """Load a bundled `.es` covenant source from `valun_core/package_data`."""
    return _pkg_files("valun_core").joinpath("package_data").joinpath(name).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Cryptographic Hashes, Domain Prefixes & secp256k1 Curve Arithmetic
# ---------------------------------------------------------------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G: tuple[int, int] = (GX, GY)
LIMIT_255 = 1 << 255

NUMS_H_HEX = "024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"

WARRANT_DOMAIN = b"valun-warrant/1"
L2_RECEIPT_V2_PREFIX = b"valun-tee-state-receipt/2:"
ZKTLS_DOMAIN_PIN_PREFIX = b"valun-zktls-domain/1:"
ZKTLS_BREACH_PREFIX = b"zktls/1:"
BTC_L2_EQUIV_PREFIX = b"valun-btc-l2-equiv/1:"

ZKTLS_MODE_SAAS_SPEND_CAP = 1
ZKTLS_MODE_BANK_WIRE = 2

BTC_L2_MODE_ARK_VTXO = 1
BTC_L2_MODE_BITVM2_ASSERT = 2

UNIT_NANOERG = 100_000
MAX_BILL_FACE_NANOERG = ((1 << 24) - 1) * UNIT_NANOERG  # 1,677,721,500,000
OPTION_BOND_PER_BILL = MAX_BILL_FACE_NANOERG // 50      # 33,554,430,000
VAULT_LIMIT_NANOERG = 99_000_000_000_000_000
PAD_NANOERG = 1_000_000
MOD_VALUE_NANOERG = 2_000_000
DISPUTE_EPOCH_BLOCKS = 720
GRACE_BLOCKS = 2_160
OPTION_DEFER_BLOCKS = 5_040

ERGO_VALIDATION_SETTINGS_HEX = (
    "10e8070001e9070001ea070001eb070001ec070001ed070001ee070001ef070001"
    "f0070001f1070001f2070001f3070001f4070001f5070001f6070001f7070001"
)
ERGO_MINER_FEE_TREE_HEX = (
    "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108"
    "cdeeac93b1a57304"
)
SCOREX_EMPTY_DIGEST_VLQ_HEX = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900"

Point = tuple[int, int] | None


def blake2b256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def normalize_fqdn(domain: str) -> str:
    clean = domain.strip().lower().rstrip(".")
    if not clean or "/" in clean or ":" in clean or " " in clean:
        raise ValueError(f"invalid server FQDN: {domain!r}")
    return clean


def compute_domain_pin(domain: str) -> bytes:
    return blake2b256(ZKTLS_DOMAIN_PIN_PREFIX + normalize_fqdn(domain).encode("ascii"))


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _secp_jac_double(X1: int, Y1: int, Z1: int) -> tuple[int, int, int]:
    if Y1 == 0 or Z1 == 0:
        return (1, 1, 0)
    Y2 = (Y1 * Y1) % P
    S = (4 * X1 * Y2) % P
    M = (3 * X1 * X1) % P
    X3 = (M * M - 2 * S) % P
    Y3 = (M * (S - X3) - 8 * Y2 * Y2) % P
    Z3 = (2 * Y1 * Z1) % P
    return (X3, Y3, Z3)


def _secp_jac_add(X1: int, Y1: int, Z1: int, X2: int, Y2: int, Z2: int) -> tuple[int, int, int]:
    if Z1 == 0:
        return (X2, Y2, Z2)
    if Z2 == 0:
        return (X1, Y1, Z1)
    Z1Z1 = (Z1 * Z1) % P
    Z2Z2 = (Z2 * Z2) % P
    U1 = (X1 * Z2Z2) % P
    U2 = (X2 * Z1Z1) % P
    S1 = (Y1 * Z2 * Z2Z2) % P
    S2 = (Y2 * Z1 * Z1Z1) % P
    H = (U2 - U1) % P
    R = (S2 - S1) % P
    if H == 0:
        if R == 0:
            return _secp_jac_double(X1, Y1, Z1)
        return (1, 1, 0)
    HH = (H * H) % P
    HHH = (H * HH) % P
    V = (U1 * HH) % P
    X3 = (R * R - HHH - 2 * V) % P
    Y3 = (R * (V - X3) - S1 * HHH) % P
    Z3 = (Z1 * Z2 * H) % P
    return (X3, Y3, Z3)


def point_mul(k: int, pt: Point = G) -> Point:
    """Multiply secp256k1 point `pt` by scalar `k` via the fixed-256-bit constant-time ladder."""
    return _ct_point_mul(k, pt)


def encode_point(pt: Point) -> bytes:
    if pt is None:
        return b"\x00" * 33
    x, y = pt
    prefix = 0x02 if (y & 1) == 0 else 0x03
    return bytes([prefix]) + x.to_bytes(32, "big")


def decode_point(raw: bytes) -> tuple[int, int]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 33 or raw[0] not in (0x02, 0x03):
        raise ValueError("invalid compressed secp256k1 point")
    x = int.from_bytes(raw[1:], "big")
    if x >= P:
        raise ValueError("secp256k1 x >= P")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if (y * y) % P != y2:
        raise ValueError("point not on secp256k1")
    if (y & 1) != (raw[0] & 1):
        y = P - y
    return (x, y)


NUMS_H = decode_point(bytes.fromhex(NUMS_H_HEX))


def det_scalar(seed: bytes) -> int:
    return int.from_bytes(blake2b256(seed), "big") % (N - 1) + 1


def keypair_from_seed(label: bytes, *, domain: bytes = b"valun/warranty/key/") -> tuple[int, bytes]:
    sk = det_scalar(domain + label)
    return sk, encode_point(point_mul(sk, G))


def frontier_keypair_from_seed(label: bytes) -> tuple[int, bytes]:
    return keypair_from_seed(label, domain=b"valun/frontier/key/")


# ---------------------------------------------------------------------------
# 2. Native ErgoScript Schnorr & `{TDX, SEV-SNP, Nitro}` 2-of-3 FROST Quorum
# ---------------------------------------------------------------------------

_SCHNORR_NONCE_COUNTER = _iter_count()


def _len_frame(data: bytes) -> bytes:
    """Explicit 4-byte big-endian length-prefix framing (prevents unframed concatenation collisions)."""
    raw = bytes(data)
    return len(raw).to_bytes(4, "big") + raw


def schnorr_sign_ergo(sk: int, message: bytes, *, aux_seed: bytes = b"") -> bytes:
    """Sign `message` with 65B `A_33 || z_32` satisfying `0 < e, z < 2^255 < N` for ErgoScript `BigInt`.

    Derives nonces exclusively via `valun_core.schnorr.hedged_nonce_scalar` with explicit
    4-byte length framing on `(message, aux_seed)`, mandatory `os.urandom(32)` hedging,
    `time.time_ns()`, and a monotonic call counter.
    """
    if not isinstance(sk, int) or isinstance(sk, bool) or not (1 <= sk < N):
        raise ValueError("secret scalar sk out of range [1, N-1]")
    sk_bytes = sk.to_bytes(32, "big")
    pk_bytes = encode_point(point_mul(sk, G))
    msg_bytes = bytes(message)
    aux_bytes = bytes(aux_seed)
    call_seq = next(_SCHNORR_NONCE_COUNTER)
    call_ts = time.time_ns()
    fresh_rand = os.urandom(32)
    framed_msg = _len_frame(msg_bytes) + _len_frame(aux_bytes)
    framed_aux = _len_frame(aux_bytes)
    for attempt in range(10_000):
        salt = (
            call_ts.to_bytes(8, "big")
            + call_seq.to_bytes(8, "big")
            + attempt.to_bytes(4, "big")
            + framed_aux
        )
        k = _hedged_nonce_scalar(
            sk_bytes,
            pk_bytes,
            framed_msg,
            domain=b"valun/surety/ergo-schnorr/2",
            aux_rand=fresh_rand,
            salt=salt,
        )
        a_bytes = encode_point(point_mul(k, G))
        e_bytes = blake2b256(a_bytes + msg_bytes + pk_bytes)
        e = int.from_bytes(e_bytes, "big")
        if not (0 < e < LIMIT_255):
            continue
        z = (k + e * sk) % N
        if not (0 < z < LIMIT_255):
            continue
        return a_bytes + z.to_bytes(32, "big")
    raise RuntimeError("failed to derive ErgoScript-compatible Schnorr nonce")


def schnorr_verify_ergo(sig65: bytes, message: bytes, pk_bytes: bytes) -> bool:
    if len(sig65) != 65 or len(pk_bytes) != 33:
        return False
    if sig65[0] not in (2, 3) or pk_bytes[0] not in (2, 3):
        return False
    if (sig65[33] & 0x80) != 0:
        return False
    try:
        a_pt = decode_point(sig65[:33])
        x_pt = decode_point(pk_bytes)
    except ValueError:
        return False
    e_bytes = blake2b256(sig65[:33] + message + pk_bytes)
    if (e_bytes[0] & 0x80) != 0:
        return False
    z = int.from_bytes(sig65[33:], "big")
    e = int.from_bytes(e_bytes, "big")
    if z <= 0 or e <= 0:
        return False
    return point_mul(z, G) == point_add(a_pt, point_mul(e, x_pt))


FROST_DOMAINS = {
    1: "GCP_INTEL_TDX",
    2: "GCP_AMD_SEV_SNP",
    3: "AWS_NITRO",
}


def lagrange_at_zero(pair: tuple[int, int]) -> dict[int, int]:
    i, j = pair
    if i not in FROST_DOMAINS or j not in FROST_DOMAINS or i >= j:
        raise ValueError(f"invalid 2-of-3 FROST signer pair: {pair}")
    return {
        i: (j * pow(j - i, -1, N)) % N,
        j: (i * pow(i - j, -1, N)) % N,
    }


class FrostQuorum:
    """Real 3-domain `{TDX, SEV-SNP, Nitro}` 2-of-3 FaFROST Threshold Signer (`ROLE_WARRANT`).

    Routes all threshold ErgoScript-Schnorr (`0 < e, z < 2^255`) signing through
    `valun_core.frost_threshold` (`FaFrostDealer` + 3 isolated `Signer`s + 3 independent
    SQLite WAL `NonceJournal`s + `Coordinator.sign_warrant`) with hedged nonces and
    explicit 4-byte length framing — zero single-RAM `_secret_shares` dictionary.
    """

    def __init__(
        self,
        *,
        group: _frost.Group,
        signers: tuple[_frost.Signer, ...],
        journals: tuple[_frost.NonceJournal, ...],
        coordinator: _frost.Coordinator,
        head_box_id: bytes,
        head_root: bytes,
    ) -> None:
        if group.context.role != _frost.ROLE_WARRANT:
            raise ValueError("FrostQuorum requires ROLE_WARRANT (0x03)")
        self._group = group
        self._signers = signers
        self._journals = journals
        self._coordinator = coordinator
        self._head_box_id = head_box_id
        self._head_root = head_root
        self._slot = 0
        self._lock = threading.RLock()

    @property
    def context_digest(self) -> bytes:
        return self._group.context.digest

    @property
    def group_pk(self) -> bytes:
        return self._group.key

    @property
    def verification_shares(self) -> dict[int, bytes]:
        return {i: self._group.verification_keys[i - 1] for i in _frost.IDS}

    @property
    def group(self) -> _frost.Group:
        return self._group

    @property
    def coordinator(self) -> _frost.Coordinator:
        return self._coordinator

    @property
    def journals(self) -> tuple[_frost.NonceJournal, ...]:
        return self._journals

    def close(self) -> None:
        with self._lock:
            for journal in self._journals:
                journal.close()

    def __enter__(self) -> FrostQuorum:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @classmethod
    def run_dkg(
        cls,
        seed: bytes,
        vault_nft: bytes,
        *,
        journal_dir: Path | str | None = None,
    ) -> FrostQuorum:
        seed_bytes = bytes(seed)
        vnft_bytes = bytes(vault_nft)
        vault_nft32 = vnft_bytes if len(vnft_bytes) == 32 else blake2b256(b"valun/vault-nft/" + vnft_bytes)
        ctx_seed = blake2b256(b"valun/frost/dkg/v2/" + _len_frame(seed_bytes) + _len_frame(vnft_bytes))

        id_secrets: dict[int, bytes] = {}
        roster_list: list[_frost.Domain] = []
        for i in _frost.IDS:
            id_sk = det_scalar(b"valun/frost/id/" + ctx_seed + bytes([i]))
            ch_sk = det_scalar(b"valun/frost/ch/" + ctx_seed + bytes([i]))
            id_secrets[i] = id_sk.to_bytes(32, "big")
            roster_list.append(
                _frost.Domain(
                    id=i,
                    identity_key=_frost._pub(id_sk),
                    evidence_digest=blake2b256(b"valun/frost/evidence/" + ctx_seed + bytes([i])),
                    channel_key=_frost._pub(ch_sk),
                )
            )

        dkg_ctx = _frost.DKGContext(
            network=blake2b256(b"valun/surety/network/v1"),
            vault_nft=vault_nft32,
            policy_digest=blake2b256(b"valun/surety/policy/v1/" + ctx_seed),
            epoch=1,
            role=_frost.ROLE_WARRANT,
            ceremony_nonce=blake2b256(b"valun/surety/ceremony/v1/" + ctx_seed + os.urandom(32)),
            roster=tuple(roster_list),
        )
        ceremony = _frost.Ceremony(dkg_ctx)
        dealers = {i: _frost.FaFrostDealer(dkg_ctx, i) for i in _frost.IDS}
        for i, dealer in dealers.items():
            ceremony.commit(i, dealer.seal)
        for i, dealer in dealers.items():
            ceremony.open(i, dealer.reveal(ceremony))
        key_shares = [
            ceremony.receive(i, {j: dealers[j].evaluation(ceremony, i) for j in _frost.IDS})
            for i in _frost.IDS
        ]
        group = key_shares[0].group

        head_box_id = blake2b256(b"valun/surety/genesis-head/" + group.context.digest)
        head_root = _frost._pub(det_scalar(b"valun/surety/genesis-root/" + group.context.digest))
        init_prop = _frost.Proposal(
            network=dkg_ctx.network,
            vault_nft=dkg_ctx.vault_nft,
            epoch=dkg_ctx.epoch,
            slot=0,
            parent_box_id=head_box_id,
            parent_root=head_root,
            next_root=head_root,
            policy_hash=dkg_ctx.policy_digest,
            journal_hash=blake2b256(b"valun/surety/genesis-journal/" + group.context.digest),
            unsigned_tx_hash=blake2b256(b""),
            profile=b"warrant",
        )

        journals: list[_frost.NonceJournal] = []
        try:
            for i in _frost.IDS:
                j_path: str | Path = (
                    Path(journal_dir) / f"domain_{i}_warrant.sqlite"
                    if journal_dir is not None
                    else ":memory:"
                )
                journal = _frost.NonceJournal(j_path)
                journal.initialize_parent(init_prop)
                journals.append(journal)
        except BaseException:
            for journal in journals:
                journal.close()
            raise

        signers = tuple(
            _frost.Signer(key_shares[i - 1], journals[i - 1], id_secrets[i])
            for i in _frost.IDS
        )
        coordinator = _frost.Coordinator(signers)
        return cls(
            group=group,
            signers=signers,
            journals=tuple(journals),
            coordinator=coordinator,
            head_box_id=head_box_id,
            head_root=head_root,
        )

    def sign_threshold(
        self,
        message: bytes,
        *,
        pair: tuple[int, int] = (1, 2),
        session_tag: bytes = b"",
    ) -> bytes:
        lagrange_at_zero(pair)
        msg_bytes = bytes(message)
        tag_bytes = bytes(session_tag)
        with self._lock:
            dkg_ctx = self._group.context
            framed_binding = blake2b256(
                b"valun/frost/warrant-session/2:"
                + _len_frame(msg_bytes)
                + _len_frame(tag_bytes)
                + bytes(pair)
                + self._slot.to_bytes(8, "big")
            )
            next_root = b"\x02" + blake2b256(b"valun/frost/warrant-root/2:" + framed_binding)
            prop = _frost.Proposal(
                network=dkg_ctx.network,
                vault_nft=dkg_ctx.vault_nft,
                epoch=dkg_ctx.epoch,
                slot=self._slot,
                parent_box_id=self._head_box_id,
                parent_root=self._head_root,
                next_root=next_root,
                policy_hash=dkg_ctx.policy_digest,
                journal_hash=framed_binding,
                unsigned_tx_hash=blake2b256(msg_bytes),
                profile=b"warrant",
            )
            signed = self._coordinator.sign_warrant(prop, msg_bytes, pair=pair)
            sig = signed.proof
            if not schnorr_verify_ergo(sig, msg_bytes, self.group_pk):
                raise RuntimeError("FROST aggregate signature failed verification")
            succ_box_id = blake2b256(
                b"valun/frost/warrant-head/2:"
                + signed.session.request.sid(self._group)
                + sig
            )
            confirmed = _frost.ConfirmedSpend(prop, succ_box_id)
            for journal in self._journals:
                journal.reconcile_l1_confirmed_parent(prop, lambda *_, sp=confirmed: sp)
            self._slot += 1
            self._head_box_id = succ_box_id
            self._head_root = next_root
            return sig


# ---------------------------------------------------------------------------
# 3. `ValunBearerWarrant` & Predicate Subject Codecs (`Slot 3` Exact ABI)
# ---------------------------------------------------------------------------

V20_R7_SLOT_CONTRACTS = (
    "v20_mod_underwrite_quota.es",
    "v20_mod_freeze_option.es",
    "v20_pair_clear.es",
    "v20_mod_predicate_claim.es",
    "v20_credit_tier_verifier.es",
)


def build_v20_r7_table_160(compiled_or_hashes: dict[str, Any] | tuple[bytes, ...] | list[bytes]) -> bytes:
    """Build and validate the 5-slot 160-byte V20 microkernel `R7` dispatch table (Slots 0..4)."""
    if isinstance(compiled_or_hashes, dict):
        slots = tuple(
            bytes.fromhex(compiled_or_hashes[name]["ergo_tree_blake2b256"])
            for name in V20_R7_SLOT_CONTRACTS
        )
    else:
        slots = tuple(bytes(h) for h in compiled_or_hashes)
    if len(slots) != 5 or any(len(s) != 32 or s == b"\x00" * 32 for s in slots) or len(set(slots)) != 5:
        raise ValueError("5-slot V20 R7 table requires 5 distinct non-zero 32-byte digests (160B)")
    return b"".join(slots)


def compute_warrant_id(vault_nft_id: bytes, claimant_pk: bytes, subject_bytes: bytes) -> bytes:
    if len(vault_nft_id) != 32 or len(claimant_pk) != 33:
        raise ValueError("compute_warrant_id requires 32B vault_nft_id and 33B claimant_pk")
    decode_point(claimant_pk)
    return blake2b256(vault_nft_id + claimant_pk + subject_bytes)


def validate_surety_series_genesis(
    vault_box: dict[str, Any],
    slot3_box: dict[str, Any],
    *,
    minted_token_supplies: dict[str, int],
    expected_quorum_pk: bytes,
    pure_surety: bool = False,
) -> bool:
    """Fail-closed genesis verifier sealing EIP-4 `BILL_AUTH` over-minting (>34) & quota abuse."""
    v_assets = vault_box.get("assets") or []
    s_assets = slot3_box.get("assets") or []
    if len(v_assets) != 2 or len(s_assets) != 1:
        raise ValueError("genesis requires 2 vault tokens and 1 Sidecar Slot 3 token")
    nft_hex = v_assets[0]["tokenId"]
    auth_hex = v_assets[1]["tokenId"]
    if nft_hex == auth_hex or s_assets[0]["tokenId"] != auth_hex:
        raise ValueError("genesis token ID binding mismatch")
    if v_assets[0]["amount"] != 1 or v_assets[1]["amount"] != 33 or s_assets[0]["amount"] != 1:
        raise ValueError("genesis token distribution must be (1 NFT, 33 vault BILL_AUTH, 1 Slot 3 BILL_AUTH)")
    if minted_token_supplies.get(nft_hex) != 1 or minted_token_supplies.get(auth_hex) != 34:
        raise ValueError("EIP-4 total minted supply must be strictly (1 VAULT_NFT, 34 BILL_AUTH)")
    s_regs = slot3_box.get("additionalRegisters") or {}
    if s_regs.get("R4") != sigma_coll_byte(bytes.fromhex(nft_hex)):
        raise ValueError("Sidecar Slot 3 R4 does not pin vault_nft_id")
    if s_regs.get("R7") != sigma_group_element(expected_quorum_pk):
        raise ValueError("Sidecar Slot 3 R7 does not pin attested 2-of-3 FROST quorum_pk")
    avl_hex = s_regs.get("R5", "")
    if not avl_hex.startswith("64") or bytes.fromhex(avl_hex)[34] != 0x01:
        raise ValueError("Sidecar Slot 3 R5 must be insert-only AvlTree (treeFlags == 0x01)")
    v_regs = vault_box.get("additionalRegisters") or {}
    v_r5_raw = bytes.fromhex(v_regs["R5"])
    if v_r5_raw[0] != 0x11:
        raise ValueError("invalid vault R5")
    if pure_surety and v_r5_raw[-1] != 0:
        raise ValueError("pure surety vault requires genesis quota m(5) == 0")
    if "R7" in v_regs:
        r7_raw = bytes.fromhex(v_regs["R7"])
        if len(r7_raw) < 3 or r7_raw[0] != 0x0E:
            raise ValueError("invalid vault R7")
        r7_len, r7_off = vlq_decode(r7_raw, 1)
        if r7_len != 160 or len(r7_raw) - r7_off != 160:
            raise ValueError("vault R7 must be 160 bytes (5-slot dispatch table)")
    return True



def pack_zktls_subject(
    *,
    zktls_quorum_pk33: bytes,
    domain_pin32: bytes,
    policy_id16: bytes,
    min_tls_ts: int,
    max_tls_ts: int,
    target_amount: int,
    mode: int,
) -> bytes:
    if len(zktls_quorum_pk33) != 33 or len(domain_pin32) != 32 or len(policy_id16) != 16:
        raise ValueError("invalid zkTLS subject slice lengths")
    raw = (
        zktls_quorum_pk33
        + domain_pin32
        + policy_id16
        + struct.pack(">QQQb", min_tls_ts, max_tls_ts, target_amount, mode)
    )
    if len(raw) != 106:
        raise ValueError(f"expected 106B zkTLS subject, got {len(raw)}")
    return raw


def zktls_breach_signing_message(
    *,
    vault_nft32: bytes,
    warrant_id32: bytes,
    subject106: bytes,
    obs_domain32: bytes,
    transcript_commit32: bytes,
    tls_ts: int,
    observed_amount: int,
) -> tuple[bytes, bytes]:
    header80 = obs_domain32 + transcript_commit32 + struct.pack(">QQ", tls_ts, observed_amount)
    if len(header80) != 80 or len(subject106) != 106:
        raise ValueError("invalid zkTLS attestation body size")
    msg = blake2b256(ZKTLS_BREACH_PREFIX + vault_nft32 + warrant_id32 + subject106[65:106] + header80)
    return header80, msg


def pack_btc_l2_subject(
    *,
    operator_pk33: bytes,
    proto_mode: int,
    round_or_graph_id: int,
    slot_id32: bytes,
    slash_cap: int,
) -> bytes:
    if len(operator_pk33) != 33 or len(slot_id32) != 32:
        raise ValueError("invalid BTC L2 subject slice lengths")
    raw = (
        operator_pk33
        + struct.pack(">bQ", proto_mode, round_or_graph_id)
        + slot_id32
        + struct.pack(">Q", slash_cap)
    )
    if len(raw) != 82:
        raise ValueError(f"expected 82B BTC L2 subject, got {len(raw)}")
    return raw


def sign_btc_l2_transition(
    operator_sk: int,
    *,
    vault_nft32: bytes,
    subject82: bytes,
    dest_or_state_hash32: bytes,
    committed_amount: int,
    aux_seed: bytes = b"",
) -> tuple[bytes, bytes, bytes]:
    """Return `(claim40, sig65, rec105)` signed under `valun-btc-l2-equiv/1:`."""
    if len(vault_nft32) != 32 or len(subject82) != 82 or len(dest_or_state_hash32) != 32:
        raise ValueError("invalid BTC L2 transition inputs")
    claim40 = dest_or_state_hash32 + struct.pack(">Q", committed_amount)
    hdr = BTC_L2_EQUIV_PREFIX + vault_nft32 + subject82[33:82]
    msg = blake2b256(hdr + claim40)
    sig65 = schnorr_sign_ergo(operator_sk, msg, aux_seed=aux_seed)
    return claim40, sig65, claim40 + sig65


def verify_btc_l2_transition(
    rec105: bytes,
    *,
    vault_nft32: bytes,
    subject82: bytes,
) -> tuple[bytes, int]:
    if len(rec105) != 105 or len(subject82) != 82:
        raise ValueError("invalid 105B BTC L2 signed transition")
    op_pk33 = subject82[:33]
    claim40 = rec105[:40]
    sig65 = rec105[40:105]
    dest32 = claim40[:32]
    amt = struct.unpack(">Q", claim40[32:40])[0]
    if amt <= 0 or amt > VAULT_LIMIT_NANOERG:
        raise ValueError("BTC L2 transition amount out of bounds")
    msg = blake2b256(BTC_L2_EQUIV_PREFIX + vault_nft32 + subject82[33:82] + claim40)
    if not schnorr_verify_ergo(sig65, msg, op_pk33):
        raise ValueError("invalid operator Schnorr signature on BTC L2 transition")
    return dest32, amt


@dataclass(frozen=True)
class ValunBearerWarrant:
    vault_nft_id: bytes      # 32 B
    warrant_id: bytes        # 32 B
    claimant_pk: bytes       # 33 B
    payout_cap: int          # u64 BE (8 B)
    expiry_height: int       # u64 BE (8 B)
    predicate_hash: bytes    # 32 B
    frost_signature: bytes   # 65 B

    def body113(self) -> bytes:
        return (
            self.warrant_id
            + self.claimant_pk
            + struct.pack(">QQ", self.payout_cap, self.expiry_height)
            + self.predicate_hash
        )

    def signing_message(self) -> bytes:
        return blake2b256(WARRANT_DOMAIN + self.vault_nft_id + self.body113())

    def to_extension_bytes(self) -> bytes:
        raw = self.body113() + self.frost_signature
        if len(raw) != 178:
            raise ValueError(f"expected 178B warrant extension, got {len(raw)}")
        return raw

    def to_http_header(self) -> str:
        full = self.vault_nft_id + self.to_extension_bytes()
        return base64.urlsafe_b64encode(full).decode("ascii").rstrip("=")

    @classmethod
    def from_http_header(cls, header_val: str) -> ValunBearerWarrant:
        pad = "=" * ((4 - len(header_val) % 4) % 4)
        raw = base64.urlsafe_b64decode(header_val + pad)
        if len(raw) != 210:
            raise ValueError(f"expected 210B decoded X-Valun-Warranty payload, got {len(raw)}")
        vault_nft = raw[:32]
        warrant_id = raw[32:64]
        claimant_pk = raw[64:97]
        payout_cap, expiry_h = struct.unpack(">QQ", raw[97:113])
        pred_hash = raw[113:145]
        sig = raw[145:210]
        return cls(vault_nft, warrant_id, claimant_pk, payout_cap, expiry_h, pred_hash, sig)

    def verify_offchain(
        self,
        quorum_pk: bytes,
        current_height: int,
        *,
        expected_subject: bytes | None = None,
        vault_maturity: int | None = None,
    ) -> bool:
        if len(self.vault_nft_id) != 32 or len(self.warrant_id) != 32 or len(self.predicate_hash) != 32:
            return False
        if self.warrant_id in (b"\x00" * 32, b"\xff" * 32):
            return False
        if self.payout_cap < UNIT_NANOERG or self.payout_cap % UNIT_NANOERG != 0:
            return False
        if current_height > self.expiry_height:
            return False
        if vault_maturity is not None and self.expiry_height >= vault_maturity + GRACE_BLOCKS:
            return False
        if expected_subject is not None:
            if self.warrant_id != compute_warrant_id(self.vault_nft_id, self.claimant_pk, expected_subject):
                return False
        return schnorr_verify_ergo(self.frost_signature, self.signing_message(), quorum_pk)

    @classmethod
    def issue(
        cls,
        quorum: FrostQuorum,
        *,
        vault_nft_id: bytes,
        warrant_id: bytes,
        claimant_pk: bytes,
        payout_cap: int,
        expiry_height: int,
        predicate_hash: bytes,
        pair: tuple[int, int] = (1, 2),
    ) -> ValunBearerWarrant:
        decode_point(claimant_pk)
        if len(vault_nft_id) != 32 or len(warrant_id) != 32 or len(predicate_hash) != 32:
            raise ValueError("32-byte digest required")
        if warrant_id in (b"\x00" * 32, b"\xff" * 32):
            raise ValueError("warrant_id cannot be Scorex AVL sentinel")
        body = warrant_id + claimant_pk + struct.pack(">QQ", payout_cap, expiry_height) + predicate_hash
        msg = blake2b256(WARRANT_DOMAIN + vault_nft_id + body)
        sig = quorum.sign_threshold(msg, pair=pair, session_tag=warrant_id)
        return cls(vault_nft_id, warrant_id, claimant_pk, payout_cap, expiry_height, predicate_hash, sig)


# ---------------------------------------------------------------------------
# 4. Bit-Exact Pure-Python Scorex `BatchAVLProver`
# ---------------------------------------------------------------------------

_LEAF_PACK = 2
_LABEL_PACK = 3
_END_PACK = 4


@dataclass
class _AvlLeaf:
    key: bytes
    value: bytes
    next_key: bytes
    visited: bool = False
    is_new: bool = True
    label: bytes | None = None


@dataclass
class _AvlInternal:
    key: bytes
    left: _AvlLeaf | _AvlInternal
    right: _AvlLeaf | _AvlInternal
    balance: int
    visited: bool = False
    is_new: bool = True
    label: bytes | None = None


def _update_leaf(node: _AvlLeaf, key: bytes, value: bytes, next_key: bytes) -> _AvlLeaf:
    if node.is_new:
        node.key = key
        node.value = value
        node.next_key = next_key
        node.label = None
        return node
    return _AvlLeaf(key=key, value=value, next_key=next_key)


def _update_internal(
    node: _AvlInternal,
    left: _AvlLeaf | _AvlInternal,
    right: _AvlLeaf | _AvlInternal,
    balance: int,
) -> _AvlInternal:
    if node.is_new:
        node.left = left
        node.right = right
        node.balance = balance
        node.label = None
        return node
    return _AvlInternal(key=node.key, left=left, right=right, balance=balance)


def _reset_tree(node: _AvlLeaf | _AvlInternal | None) -> None:
    if node is None:
        return
    was_new = node.is_new
    node.is_new = False
    node.visited = False
    if was_new and isinstance(node, _AvlInternal):
        _reset_tree(node.left)
        _reset_tree(node.right)


class ScorexBatchAVLProver:
    """Bit-exact pure-Python port of `scorex.crypto.authds.avltree.batch.BatchAVLProver`."""

    def __init__(self, key_length: int = 32, value_length_opt: int | None = 1) -> None:
        self.key_length = int(key_length)
        self.value_length_opt = None if value_length_opt is None else int(value_length_opt)
        self.neg_inf = b"\x00" * self.key_length
        self.pos_inf = b"\xff" * self.key_length
        self.height = 0
        init_val = b"" if self.value_length_opt is None else (b"\x00" * self.value_length_opt)
        self.root: _AvlLeaf | _AvlInternal = _AvlLeaf(
            key=self.neg_inf, value=init_val, next_key=self.pos_inf, visited=False, is_new=False
        )
        self.old_top_node: _AvlLeaf | _AvlInternal = self.root
        self._directions = bytearray()
        self._directions_bit_len = 0
        self._found = False

    def compute_label(self, node: _AvlLeaf | _AvlInternal) -> bytes:
        if node.label is not None:
            return node.label
        if isinstance(node, _AvlLeaf):
            node.label = blake2b256(b"\x00" + node.key + node.value + node.next_key)
            return node.label
        left_lbl = self.compute_label(node.left)
        right_lbl = self.compute_label(node.right)
        node.label = blake2b256(bytes([1, node.balance & 0xFF]) + left_lbl + right_lbl)
        return node.label

    def digest(self) -> bytes:
        return self.compute_label(self.root) + bytes([self.height & 0xFF])

    def _push_dir(self, is_left: bool) -> None:
        if (self._directions_bit_len & 7) == 0:
            self._directions.append(1 if is_left else 0)
        elif is_left:
            self._directions[self._directions_bit_len >> 3] |= 1 << (self._directions_bit_len & 7)
        self._directions_bit_len += 1

    def _next_dir_is_left(self, key: bytes, internal: _AvlInternal) -> bool:
        if self._found:
            ret = True
        elif key == internal.key:
            self._found = True
            ret = False
        elif key < internal.key:
            ret = True
        else:
            ret = False
        self._push_dir(ret)
        return ret

    def _double_left_rotate(
        self, cur_root: _AvlInternal, left_child: _AvlLeaf | _AvlInternal, right_child: _AvlInternal
    ) -> _AvlInternal:
        new_root = right_child.left
        assert isinstance(new_root, _AvlInternal)
        b = new_root.balance
        new_left_bal = -1 if b == 1 else 0
        new_right_bal = 1 if b == -1 else 0
        new_left = _update_internal(cur_root, left_child, new_root.left, new_left_bal)
        new_right = _update_internal(right_child, new_root.right, right_child.right, new_right_bal)
        return _update_internal(new_root, new_left, new_right, 0)

    def _double_right_rotate(
        self, cur_root: _AvlInternal, left_child: _AvlInternal, right_child: _AvlLeaf | _AvlInternal
    ) -> _AvlInternal:
        new_root = left_child.right
        assert isinstance(new_root, _AvlInternal)
        b = new_root.balance
        new_left_bal = -1 if b == 1 else 0
        new_right_bal = 1 if b == -1 else 0
        new_right = _update_internal(cur_root, new_root.right, right_child, new_right_bal)
        new_left = _update_internal(left_child, left_child.left, new_root.left, new_left_bal)
        return _update_internal(new_root, new_left, new_right, 0)

    def _add_node(self, leaf: _AvlLeaf, key: bytes, value: bytes) -> _AvlInternal:
        next_k = leaf.next_key
        left_leaf = _update_leaf(leaf, leaf.key, leaf.value, key)
        right_leaf = _AvlLeaf(key=key, value=value, next_key=next_k)
        return _AvlInternal(key=key, left=left_leaf, right=right_leaf, balance=0)

    def _modify_helper(
        self, r_node: _AvlLeaf | _AvlInternal, key: bytes, op_type: str, value: bytes | None
    ) -> tuple[_AvlLeaf | _AvlInternal, bool, bool, bytes | None]:
        if isinstance(r_node, _AvlLeaf):
            matched = self._found
            self._found = False
            if matched:
                if op_type == "lookup":
                    r_node.visited = True
                    return r_node, False, False, r_node.value
                raise ValueError("duplicate key in Scorex AVL+ insert")
            if op_type == "lookup":
                r_node.visited = True
                return r_node, False, False, None
            if op_type == "insert":
                assert value is not None
                if self.value_length_opt is not None and len(value) != self.value_length_opt:
                    raise ValueError("AVL value length mismatch")
                r_node.visited = True
                return self._add_node(r_node, key, value), True, True, None
            raise ValueError(f"unsupported AVL op: {op_type}")

        if self._next_dir_is_left(key, r_node):
            new_child, changed, height_inc, old_val = self._modify_helper(r_node.left, key, op_type, value)
            r_node.visited = True
            if changed:
                if height_inc and r_node.balance < 0:
                    assert isinstance(new_child, _AvlInternal)
                    if new_child.balance < 0:
                        new_r = _update_internal(r_node, new_child.right, r_node.right, 0)
                        return _update_internal(new_child, new_child.left, new_r, 0), True, False, old_val
                    return self._double_right_rotate(r_node, new_child, r_node.right), True, False, old_val
                my_height_inc = height_inc and r_node.balance == 0
                next_bal = r_node.balance - 1 if height_inc else r_node.balance
                return _update_internal(r_node, new_child, r_node.right, next_bal), True, my_height_inc, old_val
            return r_node, False, False, old_val
        else:
            new_child, changed, height_inc, old_val = self._modify_helper(r_node.right, key, op_type, value)
            r_node.visited = True
            if changed:
                if height_inc and r_node.balance > 0:
                    assert isinstance(new_child, _AvlInternal)
                    if new_child.balance > 0:
                        new_r = _update_internal(r_node, r_node.left, new_child.left, 0)
                        return _update_internal(new_child, new_r, new_child.right, 0), True, False, old_val
                    return self._double_left_rotate(r_node, r_node.left, new_child), True, False, old_val
                my_height_inc = height_inc and r_node.balance == 0
                next_bal = r_node.balance + 1 if height_inc else r_node.balance
                return _update_internal(r_node, r_node.left, new_child, next_bal), True, my_height_inc, old_val
            return r_node, False, False, old_val

    def _perform(self, key: bytes, op_type: str, value: bytes | None = None) -> bytes | None:
        if len(key) != self.key_length or key <= self.neg_inf or key >= self.pos_inf:
            raise ValueError("invalid Scorex AVL+ key")
        saved_bit_len = self._directions_bit_len
        self._found = False
        try:
            new_root, _, height_inc, old_val = self._modify_helper(self.root, key, op_type, value)
            if height_inc:
                self.height += 1
            self.root = new_root
            return old_val
        except Exception:
            old_byte_len = (saved_bit_len + 7) >> 3
            del self._directions[old_byte_len:]
            self._directions_bit_len = saved_bit_len
            if (saved_bit_len & 7) > 0 and self._directions:
                self._directions[-1] &= (1 << (saved_bit_len & 7)) - 1
            self._found = False
            raise

    def insert(self, key: bytes, value: bytes = b"\x01") -> None:
        self._perform(key, "insert", value)

    def lookup(self, key: bytes) -> bytes | None:
        return self._perform(key, "lookup")

    def _pack_tree(self, node: _AvlLeaf | _AvlInternal, chunks: list[bytes], state: dict[str, bool]) -> None:
        if not node.visited:
            chunks.append(bytes([_LABEL_PACK]))
            chunks.append(self.compute_label(node))
            state["prev_leaf_avail"] = False
            return
        node.visited = False
        if isinstance(node, _AvlLeaf):
            chunks.append(bytes([_LEAF_PACK]))
            if not state["prev_leaf_avail"]:
                chunks.append(node.key)
            chunks.append(node.next_key)
            if self.value_length_opt is None:
                chunks.append(struct.pack(">I", len(node.value)))
            chunks.append(node.value)
            state["prev_leaf_avail"] = True
        else:
            self._pack_tree(node.left, chunks, state)
            self._pack_tree(node.right, chunks, state)
            chunks.append(bytes([node.balance & 0xFF]))

    def generate_proof(self) -> bytes:
        chunks: list[bytes] = []
        self._pack_tree(self.old_top_node, chunks, {"prev_leaf_avail": False})
        chunks.append(bytes([_END_PACK]))
        chunks.append(bytes(self._directions))
        _reset_tree(self.root)
        self._directions = bytearray()
        self._directions_bit_len = 0
        self.old_top_node = self.root
        return b"".join(chunks)


# ---------------------------------------------------------------------------
# 5. Ergo Sigma-Constant, ErgoBox, Context & Unsigned TX Serializers
# ---------------------------------------------------------------------------

def vlq_encode(n: int) -> bytes:
    if n < 0:
        raise ValueError("vlq_encode requires non-negative integer")
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def vlq_decode(raw: bytes, offset: int = 0) -> tuple[int, int]:
    shift = 0
    val = 0
    idx = offset
    while True:
        b = raw[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, idx
        shift += 7


def zigzag_encode(n: int) -> int:
    return (n << 1) if n >= 0 else ((-n << 1) - 1)


def zigzag_decode(z: int) -> int:
    return (z >> 1) ^ -(z & 1)


def decode_sigma_coll_long(hex_str: str) -> list[int]:
    raw = bytes.fromhex(hex_str)
    if raw[0] != 0x11:
        raise ValueError(f"expected SColl(SLong) tag 0x11, got 0x{raw[0]:02x}")
    count, idx = vlq_decode(raw, 1)
    vals: list[int] = []
    for _ in range(count):
        zz, idx = vlq_decode(raw, idx)
        vals.append(zigzag_decode(zz))
    return vals


def sigma_byte(val: int) -> str:
    if not (-128 <= val <= 127):
        raise ValueError(f"SByte out of range: {val}")
    return bytes([0x02, val & 0xFF]).hex()


def sigma_long(val: int) -> str:
    if not (-(1 << 63) <= val < (1 << 63)):
        raise ValueError(f"SLong out of range: {val}")
    return (bytes([0x05]) + vlq_encode(zigzag_encode(val))).hex()


def sigma_big_int(val: int) -> str:
    v = int(val)
    if v == 0:
        raw = b"\x00"
    else:
        nbytes = (v.bit_length() + 8) // 8
        raw = v.to_bytes(nbytes, "big", signed=True)
        while len(raw) > 1 and (
            (raw[0] == 0x00 and (raw[1] & 0x80) == 0)
            or (raw[0] == 0xFF and (raw[1] & 0x80) != 0)
        ):
            raw = raw[1:]
    return (bytes([0x06]) + vlq_encode(len(raw)) + raw).hex()



def sigma_group_element(pubkey33: bytes) -> str:
    if len(pubkey33) != 33:
        raise ValueError("GroupElement requires 33 bytes")
    return (bytes([0x07]) + pubkey33).hex()


def sigma_coll_byte(data: bytes) -> str:
    return (bytes([0x0E]) + vlq_encode(len(data)) + data).hex()


def sigma_coll_long(values: list[int] | tuple[int, ...]) -> str:
    out = bytearray([0x11])
    out.extend(vlq_encode(len(values)))
    for v in values:
        out.extend(vlq_encode(zigzag_encode(v)))
    return out.hex()


def sigma_coll_group_element(pubkeys33: list[bytes] | tuple[bytes, ...]) -> str:
    out = bytearray([0x13])
    out.extend(vlq_encode(len(pubkeys33)))
    for pk in pubkeys33:
        if len(pk) != 33:
            raise ValueError("GroupElement in Coll requires 33 bytes")
        out.extend(pk)
    return out.hex()


def sigma_avl_tree(
    digest33: bytes,
    *,
    tree_flags: int = 0x01,
    key_length: int = 32,
    value_length_opt: int | None = 1,
) -> str:
    if len(digest33) != 33:
        raise ValueError("AvlTree digest must be 33 bytes")
    out = bytearray([0x64])
    out.extend(digest33)
    out.append(tree_flags & 0xFF)
    out.extend(vlq_encode(key_length))
    if value_length_opt is None:
        out.append(0x00)
    else:
        out.append(0x01)
        out.extend(vlq_encode(value_length_opt))
    return out.hex()


def p2pk_ergo_tree_hex(pubkey33: bytes) -> str:
    decode_point(pubkey33)
    return "0008cd" + pubkey33.hex()


def serialize_ergo_box(
    *,
    value: int,
    ergo_tree_hex: str,
    creation_height: int,
    assets: list[dict[str, Any]] | None = None,
    registers: dict[str, str] | None = None,
    tx_id_hex: str = "11" * 32,
    index: int = 0,
) -> bytes:
    out = bytearray()
    out.extend(vlq_encode(int(value)))
    out.extend(bytes.fromhex(ergo_tree_hex))
    out.extend(vlq_encode(int(creation_height)))
    toks = list(assets or [])
    out.extend(vlq_encode(len(toks)))
    for tok in toks:
        tid = bytes.fromhex(tok["tokenId"])
        if len(tid) != 32:
            raise ValueError("tokenId must be 32 bytes")
        out.extend(tid)
        out.extend(vlq_encode(int(tok["amount"])))
    regs = dict(registers or {})
    ordered_keys = sorted(regs.keys(), key=lambda k: int(k[1:]))
    out.extend(vlq_encode(len(ordered_keys)))
    for k in ordered_keys:
        out.extend(bytes.fromhex(regs[k]))
    tx_bytes = bytes.fromhex(tx_id_hex)
    if len(tx_bytes) != 32:
        raise ValueError("transactionId must be 32 bytes")
    out.extend(tx_bytes)
    out.extend(vlq_encode(int(index)))
    return bytes(out)


def box_byte_size(box_obj: dict[str, Any]) -> int:
    return len(
        serialize_ergo_box(
            value=box_obj["value"],
            ergo_tree_hex=box_obj["ergoTree"],
            creation_height=box_obj["creationHeight"],
            assets=box_obj.get("assets"),
            registers=box_obj.get("additionalRegisters"),
            tx_id_hex=box_obj["transactionId"],
            index=box_obj["index"],
        )
    )


def make_ergo_box(
    *,
    value: int,
    ergo_tree_hex: str,
    creation_height: int,
    assets: list[dict[str, Any]] | None = None,
    registers: dict[str, str] | None = None,
    tx_id_hex: str = "11" * 32,
    index: int = 0,
) -> dict[str, Any]:
    raw = serialize_ergo_box(
        value=value,
        ergo_tree_hex=ergo_tree_hex,
        creation_height=creation_height,
        assets=assets,
        registers=registers,
        tx_id_hex=tx_id_hex,
        index=index,
    )
    return {
        "boxId": blake2b256(raw).hex(),
        "value": int(value),
        "ergoTree": ergo_tree_hex,
        "assets": list(assets or []),
        "creationHeight": int(creation_height),
        "additionalRegisters": dict(registers or {}),
        "transactionId": tx_id_hex,
        "index": int(index),
    }


def _serialize_context_extension(ext: dict[str, str] | None) -> bytes:
    if not ext:
        return b"\x00"
    items = sorted((int(k), bytes.fromhex(v)) for k, v in ext.items())
    buf = bytearray(vlq_encode(len(items)))
    for var_id, raw in items:
        buf.append(var_id)
        buf.extend(raw)
    return bytes(buf)


def tx_bytes_to_sign(tx: dict[str, Any]) -> bytes:
    inputs = tx["inputs"]
    data_inputs = tx.get("dataInputs") or []
    outputs = tx["outputs"]
    buf = bytearray()
    buf.extend(vlq_encode(len(inputs)))
    for inp in inputs:
        buf.extend(bytes.fromhex(inp["boxId"]))
        buf.extend(vlq_encode(0))
        ext = inp.get("extension")
        if ext is None and isinstance(inp.get("spendingProof"), dict):
            ext = inp["spendingProof"].get("extension")
        buf.extend(_serialize_context_extension(ext))
    buf.extend(vlq_encode(len(data_inputs)))
    for dinp in data_inputs:
        buf.extend(bytes.fromhex(dinp["boxId"]))

    distinct_tokens: list[bytes] = []
    token_index: dict[bytes, int] = {}
    for out in outputs:
        for asset in out.get("assets") or []:
            tid = bytes.fromhex(asset["tokenId"])
            if tid not in token_index:
                token_index[tid] = len(distinct_tokens)
                distinct_tokens.append(tid)
    buf.extend(vlq_encode(len(distinct_tokens)))
    for tid in distinct_tokens:
        buf.extend(tid)

    buf.extend(vlq_encode(len(outputs)))
    for out in outputs:
        buf.extend(vlq_encode(int(out["value"])))
        buf.extend(bytes.fromhex(out["ergoTree"]))
        buf.extend(vlq_encode(int(out["creationHeight"])))
        assets = out.get("assets") or []
        buf.extend(vlq_encode(len(assets)))
        for asset in assets:
            tid = bytes.fromhex(asset["tokenId"])
            buf.extend(vlq_encode(token_index[tid]))
            buf.extend(vlq_encode(int(asset["amount"])))
        regs = out.get("additionalRegisters") or {}
        reg_keys = sorted(regs.keys(), key=lambda rk: int(rk[1:]))
        for idx, rk in enumerate(reg_keys):
            if rk != f"R{4 + idx}":
                raise ValueError(f"non-contiguous Ergo registers: expected R{4 + idx}, got {rk}")
        buf.extend(vlq_encode(len(reg_keys)))
        for rk in reg_keys:
            buf.extend(bytes.fromhex(regs[rk]))
    return bytes(buf)


def compute_tx_id(tx: dict[str, Any]) -> str:
    return blake2b256(tx_bytes_to_sign(tx)).hex()


def make_ergo_like_context(
    *,
    height: int,
    boxes_to_spend: list[dict[str, Any]],
    outputs: list[dict[str, Any]],
    self_index: int = 0,
    extensions: list[dict[str, str]] | None = None,
    data_boxes: list[dict[str, Any]] | None = None,
    tx_id: str | None = None,
    cost_limit: int = 1_000_000,
    timestamp_ms: int = 1_765_580_000_000,
) -> dict[str, Any]:
    zero32 = "00" * 32
    miner_pk = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    empty_avl = {
        "digest": SCOREX_EMPTY_DIGEST_VLQ_HEX,
        "treeFlags": 7,
        "keyLength": 32,
        "valueLength": None,
    }
    exts = extensions if extensions is not None else [{} for _ in boxes_to_spend]
    inputs = [
        {
            "boxId": b["boxId"],
            "spendingProof": {
                "proofBytes": "",
                "extension": dict(exts[idx]),
            },
        }
        for idx, b in enumerate(boxes_to_spend)
    ]
    d_boxes = list(data_boxes or [])
    data_inputs = [{"boxId": db["boxId"]} for db in d_boxes]
    tx_obj: dict[str, Any] = {
        "inputs": inputs,
        "dataInputs": data_inputs,
        "outputs": outputs,
    }
    tx_obj["id"] = tx_id or compute_tx_id(tx_obj)
    return {
        "lastBlockUtxoRoot": empty_avl,
        "headers": [],
        "preHeader": {
            "version": 4,
            "parentId": zero32,
            "timestamp": int(timestamp_ms),
            "nBits": 117440512,
            "height": int(height),
            "minerPk": miner_pk,
            "votes": "000000",
        },
        "dataBoxes": d_boxes,
        "boxesToSpend": boxes_to_spend,
        "spendingTransaction": tx_obj,
        "selfIndex": int(self_index),
        "extension": dict(exts[self_index]),
        "validationSettings": ERGO_VALIDATION_SETTINGS_HEX,
        "costLimit": int(cost_limit),
        "initCost": 0,
        "scriptVersion": 3,
    }


# ---------------------------------------------------------------------------
# 6. Offline Unmodified `ergo-6.0.8.jar` VM & Scala 2.12.20 Stateful Prover
# ---------------------------------------------------------------------------

def _wait_port_closed(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.15)
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return
        time.sleep(0.15)


class OfflineErgo6VM:
    """Offline loopback-only Ergo 6.0.8 REST/Sigma engine with strict teardown."""

    def __init__(
        self,
        api_port: int = 19273,
        p2p_port: int = 19274,
        api_key: str = "valun-surety-vm",
        ergo_jar: Path | str | None = None,
    ) -> None:
        self.api_port = api_port
        self.p2p_port = p2p_port
        self.api_key = api_key
        self.ergo_jar = resolve_ergo_jar(ergo_jar)
        self._proc: subprocess.Popen[bytes] | None = None
        self._tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
        self.tmp_dir: Path | None = None
        self.version: str = ""

    def http_json(self, method: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 25.0) -> tuple[int, Any]:
        url = f"http://127.0.0.1:{self.api_port}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"api_key": self.api_key, "Content-Type": "application/json"}
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                return exc.code, json.loads(raw)
            except Exception:
                return exc.code, raw
        except (urllib.error.URLError, OSError) as exc:
            return 0, str(exc)

    def compile_script(self, src: str, tree_version: int = 1) -> dict[str, Any]:
        st, addr = self.http_json("POST", "/script/p2sAddress", {"source": src, "treeVersion": tree_version})
        if st != 200 or not isinstance(addr, dict):
            raise ValueError(f"ErgoScript compile failed (HTTP {st}): {str(addr)[:700]}")
        st2, res = self.http_json("GET", "/script/addressToTree/" + addr["address"])
        if st2 != 200 or not isinstance(res, dict):
            raise ValueError(f"addressToTree failed (HTTP {st2}): {str(res)[:700]}")
        tree = bytes.fromhex(res["tree"])
        if (tree[0] & 7) != tree_version:
            raise ValueError(f"expected treeVersion={tree_version}, got header 0x{tree[0]:02x}")
        return {
            "source_sha256": sha256(src.encode("utf-8")).hex(),
            "p2s_address": addr["address"],
            "ergo_tree_hex": tree.hex(),
            "ergo_tree_bytes": len(tree),
            "ergo_tree_blake2b256": blake2b256(tree).hex(),
        }

    def execute_with_context(self, src: str, ctx: dict[str, Any], tree_version: int = 1) -> dict[str, Any]:
        st, res = self.http_json(
            "POST",
            "/script/executeWithContext",
            {"script": src, "treeVersion": tree_version, "namedConstants": {}, "context": ctx},
        )
        if st != 200 or not isinstance(res, dict):
            raise RuntimeError(f"executeWithContext HTTP {st}: {str(res)[:700]}")
        return res

    def __enter__(self) -> OfflineErgo6VM:
        if not self.ergo_jar.exists():
            raise FileNotFoundError(f"ergo-6.0.8.jar not found at {self.ergo_jar}")
        if sha256(self.ergo_jar.read_bytes()).hex() != EXPECTED_JAR_SHA256:
            raise RuntimeError("unmodified ergo-6.0.8.jar SHA-256 verification failed")
        self._tmp_ctx = tempfile.TemporaryDirectory(prefix="valun-frontier-ergo6-")
        self.tmp_dir = Path(self._tmp_ctx.name)
        (self.tmp_dir / "data").mkdir(parents=True, exist_ok=True)
        api_key_hash = blake2b256(self.api_key.encode("utf-8")).hex()
        conf_path = self.tmp_dir / "offline.conf"
        conf_path.write_text(
            f"""
ergo {{
  directory = "{(self.tmp_dir / 'data').as_posix()}"
  node {{
    mining = false
    offlineGeneration = true
    useExternalMiner = false
  }}
}}
scorex {{
  network {{
    bindAddress = "127.0.0.1:{self.p2p_port}"
    knownPeers = []
    upnpEnabled = false
    maxConnections = 0
  }}
  restApi {{
    bindAddress = "127.0.0.1:{self.api_port}"
    apiKeyHash = "{api_key_hash}"
  }}
}}
""".strip(),
            encoding="utf-8",
        )
        self._proc = subprocess.Popen(
            ["java", "-Xmx1G", "-jar", str(self.ergo_jar), "--mainnet", "-c", str(conf_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=self.tmp_dir,
            close_fds=True,
        )
        try:
            deadline = time.monotonic() + 50.0
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    raise RuntimeError(f"ergo-6.0.8.jar exited prematurely with code {self._proc.returncode}")
                st, info = self.http_json("GET", "/info", timeout=3.0)
                if st == 200 and isinstance(info, dict):
                    self.version = str(info.get("appVersion") or "").strip()
                    if self.version != "6.0.8":
                        raise RuntimeError(f"expected Ergo 6.0.8, got {self.version!r}")
                    return self
                time.sleep(0.4)
            raise RuntimeError("timed out waiting for offline ergo-6.0.8.jar REST API")
        except Exception:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=8)
            except Exception:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=5)
                except Exception:
                    pass
            self._proc = None
        _wait_port_closed(self.api_port)
        _wait_port_closed(self.p2p_port)
        if self._tmp_ctx is not None:
            for _ in range(5):
                try:
                    self._tmp_ctx.cleanup()
                    break
                except OSError:
                    time.sleep(0.2)
            self._tmp_ctx = None


def sign_and_verify_ergo6(
    tmp_dir: Path,
    scala_src_path: Path,
    requests: dict[str, dict[str, Any]],
    *,
    ergo_jar: Path | str | None = None,
) -> dict[str, dict[str, Any]]:
    if not requests:
        return {}
    resolved_jar = resolve_ergo_jar(ergo_jar)
    scala_dir = resolve_scala_cache_dir()
    jars: list[str] = []
    for name, expected_digest in SCALA_21220_SHA256.items():
        jar_path = (scala_dir / f"{name}.jar") if scala_dir is not None else (tmp_dir / f"{name}.jar")
        if not jar_path.exists():
            jar_path = tmp_dir / f"{name}.jar"
            url = f"https://repo.maven.apache.org/maven2/org/scala-lang/{name}/2.12.20/{name}-2.12.20.jar"
            with urllib.request.urlopen(url, timeout=60) as resp:
                jar_path.write_bytes(resp.read())
        actual = sha256(jar_path.read_bytes()).hex()
        if actual != expected_digest:
            raise ValueError(f"Scala 2.12.20 jar SHA-256 mismatch for {jar_path}: {actual}")
        jars.append(str(jar_path))

    classes_dir = tmp_dir / "warranty_driver_classes"
    classes_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "java",
            "-cp",
            os.pathsep.join(jars),
            "scala.tools.nsc.Main",
            "-classpath",
            os.pathsep.join([jars[1], str(resolved_jar)]),
            "-d",
            str(classes_dir),
            str(scala_src_path),
        ],
        check=True,
        cwd=tmp_dir,
        timeout=90,
    )
    payload = "".join(json.dumps(req) + "\n" for req in requests.values())
    res = subprocess.run(
        ["java", "-Xmx1G", "-cp", os.pathsep.join([str(classes_dir), str(resolved_jar)]), "WarrantySigned"],
        input=payload,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=tmp_dir,
        timeout=300,
    )
    if res.returncode != 0:
        err_preview = "\n".join(line[:260] for line in res.stderr.splitlines()[:25])
        raise RuntimeError(f"WarrantySigned failed (rc={res.returncode}):\n{err_preview}")
    rows = [json.loads(line[9:]) for line in res.stdout.splitlines() if line.startswith("WARRANTY ")]
    return dict(zip(requests.keys(), rows, strict=True))
