"""Track 1 Hostile Pre-Mainnet Red-Team Fuzz & Property Suite: Receipt, Codec & Parsing (`codec-fuzzer`).

Covers 12 distinct codec, receipt, proof-fragment, CBOR, BOLT11/Bech32, hex/base64/base64url/UTF-8,
JSON-RPC/MCP, TEE/OIDC/PKI attestation, Work Oracle AST/path, Celaut #265/#711, CLI/Observatory,
and DishonorReceipt/AES-GCM snapshot parsers across `valun_core` and `enclave`:

  1. `cbor_canonical_codec`                         (`valun_core/cbor.py`)
  2. `proof_v1z_uri_fragment_and_url_parsers`       (`#proof=v1z.` / URI fragments / `verify_attestation` / `p2p`)
  3. `real_bill_receipt_and_envelope_codec`         (`valun_core/real_bill.py` & `SignedReceiptEnvelope`)
  4. `p2p_peercard_envelope_equivocation_codec`     (`valun_core/p2p.py`)
  5. `bolt11_bech32_and_lnd_bytes_codec`            (`valun_core/lightning.py`)
  6. `mcp_jsonrpc_strict_json_and_schema_parser`    (`valun_core/mcp_server.py`)
  7. `tee_jwt_base64url_and_attestation_query`      (`enclave/tee_attestation.py`)
  8. `verify_attestation_oidc_pki_state_receipt`    (`enclave/verify_attestation.py`)
  9. `work_oracle_path_ast_and_inference_receipt`   (`valun_core/work_oracle.py`)
 10. `celaut_265_711_instrument_and_claim_codec`    (`valun_core/celaut_adapters.py`)
 11. `cli_avl_json_and_observatory_html_parsers`    (`valun_core/cli.py` & `valun_core/_observatory.py`)
 12. `clearing_dishonor_receipt_and_kms_seal_codec` (`valun_core/clearing.py` & `enclave/kms_seal.py`)

Execution modes:
- Fast CI default (`VALUN_DEEP_FUZZ` unset or `0`): 300 distinct deterministic vectors per target (3,600+ total, < 15s).
- Deep mode (`$env:VALUN_DEEP_FUZZ='1'`): 10,500+ distinct deterministic adversarial vectors PER TARGET (126,000+ total).
- Exact RNG seed controlled by `VALUN_FUZZ_SEED` (default `20261227`), isolated per target so execution order never alters vectors.
- Zero broad `except Exception: pass`: every negative vector asserts ONLY documented domain validation errors.
"""

from __future__ import annotations

import base64
import hashlib
import html
import io
import json
import math
import os
from pathlib import Path
import random
import struct
import sys
import time
from typing import Any
import zlib

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
FUZZ_DIR = Path(__file__).resolve().parent
if str(FUZZ_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZ_DIR))

from _fuzz_helpers import (  # noqa: E402
    DIGEST,
    NOW,
    b64u,
    b64u_json,
    make_base_claims,
    make_rsa_jwk_and_key,
    sign_rs256_raw,
)
from enclave import kms_seal as seal  # noqa: E402
from enclave import tee_attestation as tee  # noqa: E402
from enclave import verify_attestation as att  # noqa: E402
from valun_core._observatory import (  # noqa: E402
    bank_console,
    observatory,
    prefers_html,
    privacy_lab,
)
from valun_core.avl import ScorexAvlTree  # noqa: E402
from valun_core.cbor import (  # noqa: E402
    CborError,
    RefKind,
    TypedRef33,
    blake2b256,
    cbor_decode,
    cbor_encode,
    check_atomic_u64,
    domain_hash_cbor,
    domain_hash_jcs_sha256,
    jcs_encode,
)
from valun_core.celaut_adapters import (  # noqa: E402
    BasisCreditAdapter,
    BasisCreditNote,
    CelautAdapterError,
    ChannelRedemptionClaim,
    ErgoPrepaidChannelAdapter,
    MeterSnapshot,
    MuMeterSchedule,
    PrepaidChannelVoucher,
)
from valun_core.clearing import (  # noqa: E402
    ClearingError,
    DishonorClassification,
    DishonorLog,
    DishonorReasonCode,
    DishonorReceipt,
    NovationConsent,
)
from valun_core.cli import verify_avl_file  # noqa: E402
from valun_core.ledger import (  # noqa: E402
    BTC_SATS_ASSET_ID,
    ERG_ASSET_ID,
    USE_ASSET_ID,
    MandateGuard,
    ValunLedger,
)
from valun_core.lightning import (  # noqa: E402
    BECH32_CHARSET,
    FORBIDDEN_FEATURE_BITS,
    Bech32Error,
    Bolt11Error,
    Bolt11ValidationError,
    LightningError,
    _decode_lnd_bytes,
    bech32_decode,
    bech32_encode,
    compute_valun_description_hash,
    convertbits,
    encode_test_bolt11,
    parse_bolt11,
    validate_valun_bolt11,
)
from valun_core.mcp_server import (  # noqa: E402
    MAX_REQUEST_BYTES,
    McpValidationError,
    ValunBankMcpServer,
    _read_bounded_line,
    parse_atomic_str,
    serve_stdio,
    strict_json_loads,
)
from valun_core.node import _decode_signed_receipt_envelope, _normalize_hex32_opt  # noqa: E402
from valun_core.p2p import (  # noqa: E402
    EnvelopeSizeError,
    EnvelopeVerb,
    P2PError,
    PeerCard,
    PeerEquivocationProof,
    SignedEnvelope,
    _validate_endpoint_url,
)
from valun_core.real_bill import (  # noqa: E402
    MAX_3_WITNESS_ENVELOPE_BYTES,
    MAX_UNSIGNED_RECEIPT_BYTES,
    DeliveryClass,
    DeliveryReceipt,
    Facility,
    GuaranteeBinding,
    RealBillError,
    SignedReceiptEnvelope,
    VerificationProfile,
    WitnessAttestation,
    WitnessPolicy,
    compute_30_70_tranches,
    draw_nullifier,
    staged_expected_loss_bps,
)
from valun_core.schnorr import CryptoError, KeyPair  # noqa: E402
from valun_core.work_oracle import (  # noqa: E402
    EvalResultItem,
    ExecX86Oracle,
    FailBeforeKind,
    InferenceMeter,
    InferenceSLA,
    InferenceSpec,
    TokenCheckpointReceipt,
    WeightProvenanceAttestation,
    WorkOracleError,
    _is_harness_file,
    _normalize_file_map,
    _normalize_rel_path,
    audit_test_integrity,
    classify_failure,
    compute_eval_score_bps,
    compute_inference_charge,
    compute_p95_int,
)

DEEP_FUZZ: bool = os.environ.get("VALUN_DEEP_FUZZ", "0").strip().lower() in ("1", "true", "yes")
FUZZ_SEED: int = int(os.environ.get("VALUN_FUZZ_SEED", "20261227"))
TARGET_VECTORS: int = 10_500 if DEEP_FUZZ else 300
MIN_UNIQUE_VECTORS: int = 10_000 if DEEP_FUZZ else 250

TRACK1_TELEMETRY: dict[str, dict[str, Any]] = {}
_SHARED_KPS: tuple[KeyPair, ...] = tuple(
    KeyPair.from_seed(f"track1-shared-kp-{i}".encode()) for i in range(6)
)

HOSTILE_STRINGS: tuple[str, ...] = (
    "",
    "\x00",
    "abc\x00def",
    "\ufeff",
    "\u202eRTL-OVERRIDE\u202c",
    "\u200b\u200c\u200d",
    "١٢٣٤٥٦",
    "０１２３４５",
    "</script><script>alert(1)</script>",
    "https://enclave.valun.tech/#proof=v1z.eJxLTEoGAAJNASc",
    "  " + "a" * 62,
    "  " + "a" * 64,
    "  " + "a" * 128,
    "+100",
    "-0",
    "00",
    "01",
    "1_000",
    "NaN",
    "Infinity",
    "-Infinity",
)

INVALID_UTF8_BYTES: tuple[bytes, ...] = (
    b"\x80",
    b"\xff",
    b"\xfe\xff",
    b"\xff\xfe",
    b"\xc0\xaf",          # overlong '/'
    b"\xc1\xbf",          # overlong
    b"\xe0\x80\xaf",      # 3-byte overlong
    b"\xf0\x80\x80\xaf",  # 4-byte overlong
    b"\xed\xa0\x80",      # CESU-8 lone high surrogate U+D800
    b"\xed\xbf\xbf",      # CESU-8 lone low surrogate U+DFFF
    b"\xf4\x90\x80\x80",  # > U+10FFFF
    b"\xe2\x82",          # truncated 3-byte UTF-8
    b"\xf0\x9f\x92",      # truncated 4-byte UTF-8
)


def _target_rng(target_index: int) -> tuple[int, random.Random]:
    derived_seed = (FUZZ_SEED ^ (0x9E3779B97F4A7C15 * target_index)) & 0xFFFFFFFFFFFFFFFF
    return derived_seed, random.Random(derived_seed)


def _vec_digest(*parts: Any) -> bytes:
    h = hashlib.blake2b(digest_size=16)
    for p in parts:
        if isinstance(p, (bytes, bytearray)):
            h.update(b"B")
            h.update(len(p).to_bytes(4, "big"))
            h.update(p)
        elif isinstance(p, int) and not isinstance(p, bool) and p.bit_length() > 256:
            h.update(b"I")
            h.update((1 if p < 0 else 0).to_bytes(1, "big"))
            h.update(p.bit_length().to_bytes(4, "big"))
            h.update((abs(p) & ((1 << 128) - 1)).to_bytes(16, "big"))
        else:
            raw = repr(p).encode("utf-8", errors="surrogatepass")
            h.update(b"R")
            h.update(len(raw).to_bytes(4, "big"))
            h.update(raw)
    return h.digest()


def _record_target(
    name: str,
    *,
    seed: int,
    unique_count: int,
    valid_count: int,
    rejected_count: int,
    t0: float,
) -> None:
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    total = valid_count + rejected_count
    TRACK1_TELEMETRY[name] = {
        "seed": seed,
        "deep_fuzz": DEEP_FUZZ,
        "total_vectors": total,
        "unique_vectors": unique_count,
        "valid_roundtrips": valid_count,
        "rejected_adversarial": rejected_count,
        "elapsed_ms": elapsed_ms,
    }
    print(
        f"[track1:{name}] seed={seed} deep={DEEP_FUZZ} total={total} "
        f"unique={unique_count} valid={valid_count} rejected={rejected_count} elapsed_ms={elapsed_ms}"
    )
    assert total >= TARGET_VECTORS, f"{name}: executed {total} < required {TARGET_VECTORS}"
    assert unique_count >= MIN_UNIQUE_VECTORS, (
        f"{name}: only {unique_count} distinct vectors < required {MIN_UNIQUE_VECTORS}"
    )


def _strict_decode_proof_v1z_fragment(uri_or_fragment: str, *, max_decompressed_bytes: int = 16_384) -> dict[str, Any]:
    """Reference fail-closed `#proof=v1z.<b64url_zlib_json>` decoder enforcing bounded streaming decompression.

    Used alongside concrete Valun URL/query/JWT parsers in Target 2 to exercise `#proof=v1z.`
    URI-fragment framing, base64url canonicality, decompression-bomb protection, and strict JSON schema checks.
    """
    if not isinstance(uri_or_fragment, str) or "\x00" in uri_or_fragment:
        raise ValueError("proof fragment input must be a NUL-free string")
    try:
        uri_or_fragment.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("unpaired UTF-16 surrogate in proof fragment") from exc
    frag = uri_or_fragment.split("#", 1)[1] if "#" in uri_or_fragment else uri_or_fragment
    if not frag.startswith("proof=v1z."):
        raise ValueError("missing canonical proof=v1z. prefix")
    token_b64 = frag[len("proof=v1z.") :]
    if not token_b64 or len(token_b64) > 8_192:
        raise ValueError("proof=v1z. token missing or exceeds wire ceiling")
    compressed = tee._b64url(token_b64)
    decomp = zlib.decompressobj()
    try:
        raw = decomp.decompress(compressed, max_decompressed_bytes + 1)
        if not decomp.eof:
            tail = decomp.flush(max_decompressed_bytes + 1 - len(raw))
            raw += tail
    except zlib.error as exc:
        raise ValueError("corrupted zlib stream in proof=v1z. token") from exc
    if len(raw) > max_decompressed_bytes or decomp.unconsumed_tail or not decomp.eof:
        raise ValueError("proof=v1z. decompression bomb or truncated deflate stream rejected")
    if decomp.unused_data:
        raise ValueError("trailing bytes after zlib stream in proof=v1z. token")
    return tee._json_object(raw)


# ===========================================================================
# TARGET 1: Canonical RFC 8949 CBOR, JCS JSON & TypedRef33 (`valun_core/cbor.py`)
# ===========================================================================


def _gen_canonical_cbor_value(rng: random.Random, depth: int = 0) -> Any:
    if depth >= 3:
        kind = rng.randint(0, 5)
    else:
        kind = rng.randint(0, 7)
    if kind == 0:
        return None
    if kind == 1:
        return rng.choice((False, True))
    if kind == 2:
        return rng.choice(
            (
                0,
                1,
                23,
                24,
                255,
                256,
                65535,
                65536,
                (1 << 32) - 1,
                1 << 32,
                (1 << 63) - 1,
                (1 << 64) - 1,
                -1,
                -24,
                -25,
                -256,
                -257,
                -65536,
                -65537,
                -(1 << 32),
                -(1 << 63),
                -(1 << 64),
                rng.randint(-(1 << 60), 1 << 60),
            )
        )
    if kind == 3:
        return rng.randbytes(rng.randint(0, 40))
    if kind == 4:
        alphabet = ("alpha", "beta", "λ-utf8", "漢字", "🚀", "line\nfeed", "")
        return f"{rng.choice(alphabet)}-{rng.randint(0, 1_000_000)}"
    if kind == 5:
        return [
            _gen_canonical_cbor_value(rng, depth + 1)
            for _ in range(rng.randint(0, 4))
        ]
    if kind == 6:
        return [_gen_canonical_cbor_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    # Map with strictly non-colliding typed keys (avoiding int/bool collision in generated valid dicts)
    out: dict[Any, Any] = {}
    for idx in range(rng.randint(0, 5)):
        k = f"k{idx}_{rng.randint(0, 99999)}" if rng.random() < 0.5 else (idx + 2 + rng.randint(0, 5000))
        out[k] = _gen_canonical_cbor_value(rng, depth + 1)
    return out


def test_target01_cbor_jcs_and_typedref33_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(1)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    # Deterministic boundary & regression checks first
    for kind in RefKind:
        raw32 = blake2b256(f"ref-{int(kind)}".encode())
        ref = TypedRef33(kind, bytearray(raw32))
        assert isinstance(ref.raw_id, bytes)
        parsed_ref = TypedRef33.from_bytes(ref.to_bytes(), expected_kind=kind)
        assert parsed_ref == ref and len(ref.to_hex()) == 66
        assert cbor_decode(cbor_encode(ref)) == ref.to_bytes()
        seen.add(_vec_digest("ref_ok", ref.to_bytes()))
        valid_cnt += 1

    for bad_float in (0.0, -0.0, 1.5, -1e99, float("nan"), float("inf"), float("-inf")):
        with pytest.raises(CborError):
            cbor_encode(bad_float)
        with pytest.raises(ValueError):
            jcs_encode({"x": bad_float})
        seen.add(_vec_digest("float_forbid", repr(bad_float)))
        rej_cnt += 1

    for bad_int in (1 << 64, (1 << 64) + 1, -(1 << 64) - 1, 10**5000, -(10**5000)):
        with pytest.raises(CborError):
            cbor_encode(bad_int)
        seen.add(_vec_digest("huge_int", bad_int))
        rej_cnt += 1

    for bad_u64 in (True, False, -1, -(1 << 63), 1 << 63, 1 << 64, 10**5000, 1.0, "100", None):
        with pytest.raises(ValueError):
            check_atomic_u64(bad_u64)  # type: ignore[arg-type]
        seen.add(_vec_digest("u64_bad", type(bad_u64).__name__, bad_u64))
        rej_cnt += 1
    with pytest.raises(ValueError):
        check_atomic_u64(0, allow_zero=False)
    seen.add(_vec_digest("u64_zero_disallowed"))
    rej_cnt += 1

    with pytest.raises(ValueError):
        domain_hash_cbor("bad\x00tag", {"a": 1})
    with pytest.raises(ValueError):
        domain_hash_jcs_sha256("bad\x00tag", {"a": 1})
    with pytest.raises(ValueError):
        jcs_encode({1: "non-string-key"})
    seen.add(_vec_digest("domain_nul_tags"))
    rej_cnt += 3

    # Regression T1-CROSS-CBOR-01:
    # 1) Python int/bool CBOR map-key collision `{1: "ok", True: "evil"}` & `{0: "ok", False: "evil"}`
    for colliding_map_wire in (b"\xa2\x01\x62ok\xf5\x64evil", b"\xa2\x00\x62ok\xf4\x64evil"):
        with pytest.raises(CborError):
            cbor_decode(colliding_map_wire)
    # 2) Unpaired UTF-16 surrogates in `cbor_encode` (top-level str, dict key, dict value) raise `CborError`
    for bad_surr_obj in ("\ud800", ["\udfff"], {"\ud800": 1}, {"ok": "\udc00"}):
        with pytest.raises(CborError):
            cbor_encode(bad_surr_obj)
    # 3) Deeply nested (> 64 levels) containers in `cbor_encode` and `jcs_encode` raise `CborError`/`ValueError` (never RecursionError)
    deep_list: Any = 0
    deep_jcs: Any = 0
    for _ in range(70):
        deep_list = [deep_list]
        deep_jcs = {"a": deep_jcs}
    with pytest.raises(CborError):
        cbor_encode(deep_list)
    with pytest.raises(ValueError):
        jcs_encode(deep_jcs)
    # 4) Non-bytes inputs to `cbor_decode` and `TypedRef33.from_bytes` raise `CborError` / `ValueError` (never TypeError)
    for non_bytes in ("a" * 33, 12345, [1] * 33, None):
        with pytest.raises(CborError):
            cbor_decode(non_bytes)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            TypedRef33.from_bytes(non_bytes)  # type: ignore[arg-type]
    seen.add(_vec_digest("cbor_cross_regressions_t1"))
    rej_cnt += 16

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 10
        idx += 1

        if mode in (0, 1):
            # Canonical CBOR bijection & deterministic re-encoding
            val = _gen_canonical_cbor_value(rng)
            enc1 = cbor_encode(val)
            dec = cbor_decode(enc1)
            assert dec == val
            enc2 = cbor_encode(dec)
            assert enc1 == enc2
            seen.add(_vec_digest("cbor_rt", idx, enc1))
            valid_cnt += 1

        elif mode == 2:
            # Truncate valid multi-byte CBOR at an interior byte boundary
            val = [rng.randint(256, 1 << 40), rng.randbytes(rng.randint(4, 24)), {"k": f"v{idx}"}]
            enc = cbor_encode(val)
            cut = rng.randint(0, len(enc) - 1)
            truncated = enc[:cut]
            with pytest.raises(CborError):
                cbor_decode(truncated)
            seen.add(_vec_digest("cbor_trunc", idx, cut, truncated))
            rej_cnt += 1

        elif mode == 3:
            # Trailing bytes after valid CBOR payload
            enc = cbor_encode({"seq": idx, "raw": rng.randbytes(8)})
            trailing = enc + rng.randbytes(rng.randint(1, 16))
            with pytest.raises(CborError):
                cbor_decode(trailing)
            seen.add(_vec_digest("cbor_trail", idx, trailing))
            rej_cnt += 1

        elif mode == 4:
            # Non-canonical overlong CBOR uint encodings across major 0 & 1
            major = rng.choice((0, 1)) << 5
            sub = idx % 4
            if sub == 0:
                v = rng.randint(0, 23)
                wire = bytes([major | 24, v])
            elif sub == 1:
                v = rng.randint(0, 255)
                wire = bytes([major | 25]) + v.to_bytes(2, "big")
            elif sub == 2:
                v = rng.randint(0, 65535)
                wire = bytes([major | 26]) + v.to_bytes(4, "big")
            else:
                v = rng.randint(0, 0xFFFFFFFF)
                wire = bytes([major | 27]) + v.to_bytes(8, "big")
            with pytest.raises(CborError):
                cbor_decode(wire)
            seen.add(_vec_digest("cbor_noncanon_int", idx, wire))
            rej_cnt += 1

        elif mode == 5:
            # Forbidden tags, floats, simple values, indefinite-length items, reserved AI
            sub = idx % 5
            if sub == 0:
                # Semantic tag (major 6)
                wire = bytes([0xC0 | rng.randint(0, 23)]) + cbor_encode(idx)
            elif sub == 1:
                # IEEE-754 float64 (0xfb)
                fval = rng.choice((0.0, -0.0, float("nan"), float("inf"), float("-inf"), idx * 0.5))
                wire = b"\xfb" + struct.pack(">d", fval)
            elif sub == 2:
                # Indefinite-length byte/text/array/map (ai=31)
                wire = bytes([(rng.choice((2, 3, 4, 5)) << 5) | 31]) + b"\xff"
            elif sub == 3:
                # Reserved additional info 28..30
                wire = bytes([(rng.randint(0, 5) << 5) | rng.choice((28, 29, 30))]) + rng.randbytes(4)
            else:
                # Forbidden major 7 simple values (excluding 20, 21, 22)
                ai = rng.choice([x for x in range(0, 28) if x not in (20, 21, 22)])
                wire = bytes([0xE0 | ai]) + (rng.randbytes(1) if ai == 24 else b"")
            with pytest.raises(CborError):
                cbor_decode(wire)
            seen.add(_vec_digest("cbor_forbidden_major", idx, wire))
            rej_cnt += 1

        elif mode == 6:
            # Invalid UTF-8 inside CBOR text string (major 3)
            bad_utf8 = INVALID_UTF8_BYTES[idx % len(INVALID_UTF8_BYTES)] + rng.randbytes(rng.randint(0, 6))
            # Ensure it is genuinely invalid UTF-8
            try:
                bad_utf8.decode("utf-8")
                bad_utf8 = b"\xed\xa0\x80" + bad_utf8
            except UnicodeDecodeError:
                pass
            hdr = bytes([0x60 | len(bad_utf8)]) if len(bad_utf8) < 24 else bytes([0x78, len(bad_utf8)])
            wire = hdr + bad_utf8
            with pytest.raises(CborError):
                cbor_decode(wire)
            seen.add(_vec_digest("cbor_bad_utf8", idx, wire))
            rej_cnt += 1

        elif mode == 7:
            # Duplicate / unsorted / unhashable CBOR map keys
            sub = idx % 3
            k1 = cbor_encode(f"key_{idx}_a")
            k2 = cbor_encode(f"key_{idx}_b")
            lo, hi = (k1, k2) if k1 < k2 else (k2, k1)
            if sub == 0:
                # Duplicate key
                wire = b"\xa2" + lo + cbor_encode(1) + lo + cbor_encode(2)
            elif sub == 1:
                # Reverse non-canonical key ordering
                wire = b"\xa2" + hi + cbor_encode(1) + lo + cbor_encode(2)
            else:
                # Unhashable list key in map
                wire = b"\xa1" + cbor_encode([idx]) + cbor_encode(1)
            with pytest.raises(CborError):
                cbor_decode(wire)
            seen.add(_vec_digest("cbor_bad_map", idx, wire))
            rej_cnt += 1

        elif mode == 8:
            # Deeply nested CBOR bomb (> 64 levels) & huge declared length on tiny buffer
            if idx % 2 == 0:
                depth = rng.randint(66, 140)
                wire = (b"\x81" * depth) + cbor_encode(idx)
            else:
                major_hdr = rng.choice((0x5B, 0x7B, 0x9B, 0xBB))
                declared_len = (1 << 62) + idx
                wire = bytes([major_hdr]) + declared_len.to_bytes(8, "big") + rng.randbytes(4)
            with pytest.raises(CborError):
                cbor_decode(wire)
            seen.add(_vec_digest("cbor_bomb", idx, wire))
            rej_cnt += 1

        else:
            # TypedRef33 malformed wire lengths, unknown RefKind tags, or mismatched expected_kind
            sub = idx % 3
            if sub == 0:
                bad_len = rng.choice((0, 1, 31, 32, 34, 65))
                raw = rng.randbytes(bad_len)
                with pytest.raises(ValueError):
                    TypedRef33.from_bytes(raw)
                seen.add(_vec_digest("ref_len", idx, raw))
            elif sub == 1:
                bad_tag = rng.choice([0, 7, 8, 99, 255])
                raw = bytes([bad_tag]) + rng.randbytes(32)
                with pytest.raises(ValueError):
                    TypedRef33.from_bytes(raw)
                seen.add(_vec_digest("ref_tag", idx, raw))
            else:
                raw = bytes([int(RefKind.BOX)]) + rng.randbytes(32)
                with pytest.raises(ValueError):
                    TypedRef33.from_bytes(raw, expected_kind=RefKind.RECEIPT)
                seen.add(_vec_digest("ref_kind_mismatch", idx, raw))
            rej_cnt += 1

    _record_target(
        "cbor_canonical_codec",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 2: `#proof=v1z.` URI-Fragment Proof Tokens, Decompression Bombs & URL Parsers
# ===========================================================================


def test_target02_proof_v1z_uri_fragment_and_url_parsers_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(2)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    # Pre-build a 2 MiB zero-run zlib decompression bomb (~2 KiB compressed) for bounded streaming bomb tests
    bomb_compressed = zlib.compress(b'{"a":"' + (b"0" * (2 * 1024 * 1024)) + b'"}', level=9)
    bomb_b64u = b64u(bomb_compressed)

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode == 0:
            # Valid `#proof=v1z.<b64u>` round-trip + valid clean endpoint URL normalization
            payload = {
                "v": 1,
                "seq": idx,
                "receipt_id": blake2b256(f"v1z-{idx}".encode()).hex(),
                "atoms": str(1000 + idx),
            }
            comp = zlib.compress(jcs_encode(payload), level=6)
            uri = f"https://peer.example/verify#proof=v1z.{b64u(comp)}"
            decoded = _strict_decode_proof_v1z_fragment(uri)
            assert decoded == payload
            clean_ep = _validate_endpoint_url(f"https://peer-{idx}.example:8443/")
            assert clean_ep == f"https://peer-{idx}.example:8443"
            seen.add(_vec_digest("v1z_ok", idx, uri))
            valid_cnt += 1

        elif mode == 1:
            # `#proof=v1z.` fragment injected into enclave `verify_remote_enclave` & P2P `_validate_endpoint_url`
            frag_tok = b64u(rng.randbytes(rng.randint(4, 32)))
            injected_url = rng.choice(
                (
                    f"https://enclave.valun.tech/#proof=v1z.{frag_tok}",
                    f"http://127.0.0.1:9100#proof=v1z.{frag_tok}",
                    f"https://enclave.valun.tech/?proof=v1z.{frag_tok}",
                    f"http://user:pass@127.0.0.1:9100/path",
                    f"http://127.0.0.1:{65536 + (idx % 30000)}",
                    f"javascript:alert({idx})//#proof=v1z.{frag_tok}",
                    f"file:///etc/passwd#proof=v1z.{frag_tok}",
                    f"http://127.0.0.1:9100/\x00{idx}",
                )
            )
            with pytest.raises(att.AttestationVerificationError) as att_exc:
                att.verify_remote_enclave(injected_url, expected_digest=DIGEST)
            assert att_exc.value.code == "E_URL"
            with pytest.raises(P2PError) as p2p_exc:
                _validate_endpoint_url(injected_url)
            assert p2p_exc.value.error_code == "E_INVALID_URL"
            seen.add(_vec_digest("url_fragment_reject", idx, injected_url))
            rej_cnt += 1

        elif mode == 2:
            # `#proof=v1z.` zlib decompression bomb (2 MiB expansion > 16 KiB limit) + trailing bytes after zlib
            if idx % 2 == 0:
                mut_bomb = bomb_b64u if idx == 2 else b64u(bomb_compressed + b"")  # vary prefix/uri
                uri = f"https://peer.example/r/{idx}#proof=v1z.{mut_bomb}"
            else:
                good = zlib.compress(jcs_encode({"seq": idx}))
                uri = f"https://peer.example/r/{idx}#proof=v1z.{b64u(good + rng.randbytes(rng.randint(1, 12)))}"
            with pytest.raises(ValueError):
                _strict_decode_proof_v1z_fragment(uri)
            seen.add(_vec_digest("v1z_bomb_or_trail", idx, uri[:120]))
            rej_cnt += 1

        elif mode == 3:
            # Truncated / bit-flipped zlib deflate stream inside `#proof=v1z.`
            comp = bytearray(zlib.compress(jcs_encode({"receipt": idx, "data": "x" * 64})))
            if idx % 2 == 0:
                cut = rng.randint(1, len(comp) - 1)
                corrupted = bytes(comp[:cut])
            else:
                pos = rng.randint(0, len(comp) - 1)
                comp[pos] ^= rng.randint(1, 255)
                corrupted = bytes(comp)
            uri = f"#proof=v1z.{b64u(corrupted)}"
            with pytest.raises(ValueError):
                _strict_decode_proof_v1z_fragment(uri)
            seen.add(_vec_digest("v1z_corrupt_zlib", idx, corrupted))
            rej_cnt += 1

        elif mode == 4:
            # Malformed `#proof=` prefix, padded/non-canonical base64url, or standard base64 `+/=`
            bad_frag = rng.choice(
                (
                    f"#proof=v0z.{b64u(rng.randbytes(12))}",
                    f"#proof=v1.{b64u(rng.randbytes(12))}",
                    f"#proof=v1z.{b64u(rng.randbytes(10))}==",
                    f"#proof=v1z.{'A' * (4 * (idx % 10) + 1)}",  # len % 4 == 1 impossible in base64url
                    f"#proof=v1z.AB+C/D{idx}",
                    "#proof=v1z.",
                    f"#proof=v1z.ab\x00cd{idx}",
                    f"#proof=v1z.\ud800{idx}",
                )
            )
            with pytest.raises(ValueError):
                _strict_decode_proof_v1z_fragment(bad_frag)
            seen.add(_vec_digest("v1z_bad_b64_or_prefix", idx, bad_frag))
            rej_cnt += 1

        elif mode == 5:
            # Valid zlib + base64url wrapping malformed/forbidden JSON inside `#proof=v1z.`
            bad_json_raw = rng.choice(
                (
                    f'{{"dup":{idx},"dup":2}}'.encode(),
                    f'{{"nan":NaN,"i":{idx}}}'.encode(),
                    f'{{"inf":Infinity,"i":{idx}}}'.encode(),
                    f'[{idx}, 1, 2]'.encode(),
                    f'{{"surrogate":"\\ud800","i":{idx}}}'.encode(),
                    INVALID_UTF8_BYTES[idx % len(INVALID_UTF8_BYTES)] + str(idx).encode(),
                    (b'{"a":' * 70) + b"1" + (b"}" * 70),
                )
            )
            uri = f"#proof=v1z.{b64u(zlib.compress(bad_json_raw))}"
            with pytest.raises(ValueError):
                _strict_decode_proof_v1z_fragment(uri)
            seen.add(_vec_digest("v1z_bad_inner_json", idx, bad_json_raw))
            rej_cnt += 1

        elif mode == 6:
            # Unpaired UTF-16 surrogate, whitespace, RTL override, or >512 char URL in `_validate_endpoint_url`
            bad_ep = rng.choice(
                (
                    f"https://peer.example/{'a' * 515}_{idx}",
                    f"https://peer.example/space {idx}",
                    f"https://peer.example/\ud800{idx}",
                    f"ftp://peer.example/{idx}",
                    f"https:///missing-host-{idx}",
                    "",
                )
            )
            with pytest.raises(P2PError) as exc:
                _validate_endpoint_url(bad_ep)
            assert exc.value.error_code == "E_INVALID_URL"
            seen.add(_vec_digest("bad_ep", idx, bad_ep[:80]))
            rej_cnt += 1

        else:
            # `_check_url` HTTPS-only enforcement in `enclave/verify_attestation.py`
            bad_https_url = rng.choice(
                (
                    f"http://insecure-{idx}.example/jwks",
                    f"https://user@host-{idx}.example/jwks",
                    f"data:application/json;base64,{idx}",
                    12345 + idx,  # type: ignore[arg-type]
                )
            )
            with pytest.raises(att.AttestationVerificationError) as exc:
                att._check_url(bad_https_url, https_only=True)  # type: ignore[arg-type]
            assert exc.value.code == "E_URL"
            seen.add(_vec_digest("att_check_url", idx, bad_https_url))
            rej_cnt += 1

    _record_target(
        "proof_v1z_uri_fragment_and_url_parsers",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 3: Real-Bill DeliveryReceipt & SignedReceiptEnvelope (`valun_core/real_bill.py`)
# ===========================================================================


def test_target03_real_bill_receipt_and_envelope_codec_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(3)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    w1, w2, w3, buyer, supplier, house = _SHARED_KPS
    pre_sigs = (
        w1.sign(b"t3-pre-sig-w1"),
        b"\x02" + (b"\x11" * 64),
        b"\x02" + (b"\x22" * 64),
    )
    pre_buyer_sig = b"\x02" + (b"\x33" * 64)

    def _make_valid_envelope(i: int, *, live_sign: bool = False) -> tuple[DeliveryReceipt, SignedReceiptEnvelope]:
        tranche = i % 2
        fid = blake2b256(f"fid-{i}".encode())
        pred = blake2b256(f"pred-{i}".encode()) if tranche == 1 else None
        st = 1_700_000_000 + i
        r = DeliveryReceipt(
            facility_id=fid,
            tranche=tranche,
            delivery_class=DeliveryClass(i % 4),
            predicate_root=blake2b256(f"pr-{i}".encode()),
            input_root=blake2b256(f"ir-{i}".encode()),
            environment_root=blake2b256(f"er-{i}".encode()),
            output_root=blake2b256(f"or-{i}".encode()),
            execution_trace_root=blake2b256(f"tr-{i}".encode()),
            evidence_manifest_root=blake2b256(f"mr-{i}".encode()),
            started_at=st,
            completed_at=st + 10,
            evidence_expiry=st + 3600,
            contract_nonce=i + 1,
            predecessor_receipt=pred,
            verification_profile=VerificationProfile(i % 5),
            passed=(i % 3 != 0),
        )
        rid = r.receipt_id()
        att_ts = st + 11
        atts = tuple(
            WitnessAttestation(
                witness_pubkey=kp.pubkey,
                attested_at=att_ts,
                signature=(
                    kp.sign(domain_hash_cbor("valun/attestation/1", [rid, att_ts]))
                    if live_sign
                    else pre_sigs[k_idx]
                ),
            )
            for k_idx, kp in enumerate((w1, w2, w3)[: 1 + (i % 3)])
        )
        bsig = (
            (
                buyer.sign(domain_hash_cbor("valun/buyer-accept/1", [fid, rid, 1]))
                if live_sign
                else pre_buyer_sig
            )
            if tranche == 1
            else None
        )
        return r, SignedReceiptEnvelope(receipt=r, attestations=atts, buyer_acceptance_sig=bsig)

    # Regressions T1-CROSS-NODE-01 & T1-CROSS-REALBILL-01:
    # 1) `_decode_signed_receipt_envelope` rejects `10**10` integer OOM DoS and `32` integer zero-byte forgery (`bytes(32)`)
    base_r0, _ = _make_valid_envelope(0, live_sign=False)
    for bad_cbor_bytes_field in (10**10, 32, "a" * 32, [0] * 32):
        bad_rmap = base_r0.to_cbor_map()
        bad_rmap[1] = bad_cbor_bytes_field
        with pytest.raises(P2PError):
            _decode_signed_receipt_envelope(cbor_encode({0: bad_rmap, 1: [], 2: None}))
    # 2) `_normalize_hex32_opt` rejects whitespace-padded 62-hex strings (`"  " + "aa"*31`)
    with pytest.raises(P2PError):
        _normalize_hex32_opt("  " + ("aa" * 31))
    # 3) `DeliveryReceipt` & `draw_nullifier` reject boolean `tranche=False`/`True` and non-bytes 32-char strings
    for bad_tranche in (False, True):
        with pytest.raises(RealBillError):
            DeliveryReceipt(
                b"\x11" * 32, bad_tranche, DeliveryClass.SOFTWARE_PATCH,  # type: ignore[arg-type]
                b"\x22" * 32, b"\x22" * 32, b"\x22" * 32, b"\x22" * 32, b"\x22" * 32, b"\x22" * 32,
                10, 20, 30, 1, b"\x33" * 32 if bad_tranche else None, VerificationProfile.V0_SIGNED_EVENT, True,
            )
        with pytest.raises(RealBillError):
            draw_nullifier(b"\x11" * 32, bad_tranche)  # type: ignore[arg-type]
    with pytest.raises(RealBillError):
        draw_nullifier("a" * 32, 0)  # type: ignore[arg-type]
    seen.add(_vec_digest("rb_node_cross_regressions"))
    rej_cnt += 10

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode in (0, 1):
            r, env = _make_valid_envelope(idx, live_sign=(idx == 1 or idx % 1024 == 1))
            unsigned_raw = r.encode_unsigned()
            assert len(unsigned_raw) <= MAX_UNSIGNED_RECEIPT_BYTES
            env_raw = env.encode()
            assert len(env_raw) <= MAX_3_WITNESS_ENVELOPE_BYTES
            decoded = _decode_signed_receipt_envelope(env_raw)
            assert decoded == env
            assert decoded.encode() == env_raw
            assert decoded.receipt.receipt_id() == r.receipt_id()
            assert r.typed_ref().kind == RefKind.RECEIPT
            l0, l1 = compute_30_70_tranches(4 + idx)
            assert l0 + l1 == 4 + idx and l0 >= 1 and l1 >= 1
            seen.add(_vec_digest("rb_rt", idx, env_raw))
            valid_cnt += 1

        elif mode == 2:
            # Truncate valid SignedReceiptEnvelope CBOR at byte boundaries
            _, env = _make_valid_envelope(idx)
            raw = env.encode()
            cut = rng.randint(0, len(raw) - 1)
            with pytest.raises((CborError, P2PError, RealBillError, ValueError)):
                _decode_signed_receipt_envelope(raw[:cut])
            seen.add(_vec_digest("rb_trunc", idx, cut, raw[:cut]))
            rej_cnt += 1

        elif mode == 3:
            # Trailing bytes after SignedReceiptEnvelope CBOR
            _, env = _make_valid_envelope(idx)
            raw = env.encode() + rng.randbytes(rng.randint(1, 16))
            with pytest.raises(CborError):
                _decode_signed_receipt_envelope(raw)
            seen.add(_vec_digest("rb_trail", idx, raw))
            rej_cnt += 1

        elif mode == 4:
            # DeliveryReceipt invariant violations (tranche/predecessor/timestamps/root lengths)
            fid = blake2b256(f"bad-r-{idx}".encode())
            h32 = b"\x22" * 32
            sub = idx % 5
            with pytest.raises(RealBillError):
                if sub == 0:
                    # Tranche 0 must NOT carry predecessor_receipt
                    DeliveryReceipt(fid, 0, DeliveryClass.SOFTWARE_PATCH, h32, h32, h32, h32, h32, h32, 10, 20, 30, 1, h32, VerificationProfile.V0_SIGNED_EVENT, True)
                elif sub == 1:
                    # Tranche 1 MUST carry 32-byte predecessor_receipt
                    DeliveryReceipt(fid, 1, DeliveryClass.SOFTWARE_PATCH, h32, h32, h32, h32, h32, h32, 10, 20, 30, 1, None, VerificationProfile.V0_SIGNED_EVENT, True)
                elif sub == 2:
                    # Non-monotonic timestamps started_at > completed_at
                    DeliveryReceipt(fid, 0, DeliveryClass.SOFTWARE_PATCH, h32, h32, h32, h32, h32, h32, 50, 20, 60, 1, None, VerificationProfile.V0_SIGNED_EVENT, True)
                elif sub == 3:
                    # Invalid tranche number
                    DeliveryReceipt(fid, 2 + idx, DeliveryClass.SOFTWARE_PATCH, h32, h32, h32, h32, h32, h32, 10, 20, 30, 1, None, VerificationProfile.V0_SIGNED_EVENT, True)
                else:
                    # Wrong root byte length
                    bad_root = rng.randbytes(rng.choice((0, 16, 31, 33, 64)))
                    DeliveryReceipt(fid, 0, DeliveryClass.SOFTWARE_PATCH, bad_root, h32, h32, h32, h32, h32, 10, 20, 30, 1, None, VerificationProfile.V0_SIGNED_EVENT, True)
            seen.add(_vec_digest("rb_inv", idx, sub))
            rej_cnt += 1

        elif mode == 5:
            # Invalid enum tags or outer CBOR schema in `_decode_signed_receipt_envelope`
            r, _ = _make_valid_envelope(idx)
            rmap = r.to_cbor_map()
            sub = idx % 4
            if sub == 0:
                rmap[3] = 4 + (idx % 100)  # invalid DeliveryClass
                wire = cbor_encode({0: rmap, 1: [], 2: None})
            elif sub == 1:
                rmap[15] = 5 + (idx % 100)  # invalid VerificationProfile
                wire = cbor_encode({0: rmap, 1: [], 2: None})
            elif sub == 2:
                rmap[0] = 2 + idx  # unsupported receipt version
                wire = cbor_encode({0: rmap, 1: [], 2: None})
            else:
                wire = cbor_encode({0: rmap, 1: [[w1.pubkey, 100]], 2: None})  # 2-tuple attestation instead of 3
            with pytest.raises((P2PError, RealBillError, ValueError)):
                _decode_signed_receipt_envelope(wire)
            seen.add(_vec_digest("rb_wire_schema", idx, wire))
            rej_cnt += 1

        elif mode == 6:
            # WitnessPolicy & GuaranteeBinding & Facility validation violations
            sub = idx % 5
            with pytest.raises((RealBillError, CryptoError, ValueError)):
                if sub == 0:
                    # Quorum M >= 2 with single domain
                    WitnessPolicy(quorum_m=2, witness_pubkeys=(w1.pubkey, w2.pubkey), witness_domains=(f"same-{idx}.org", f"same-{idx}.org"))
                elif sub == 1:
                    # Duplicate witness pubkey
                    WitnessPolicy(quorum_m=1, witness_pubkeys=(w1.pubkey, w1.pubkey), witness_domains=(f"a-{idx}", f"b-{idx}"))
                elif sub == 2:
                    # GuaranteeBinding wrong RefKind (TRACKER instead of RESERVE)
                    GuaranteeBinding(house.pubkey, blake2b256(f"g-{idx}".encode()), 5000, 1000, 10, TypedRef33(RefKind.TRACKER, b"\x11" * 32))
                elif sub == 3:
                    # Facility face_ceiling < 4 or bool
                    compute_30_70_tranches(rng.choice((0, 1, 2, 3, -5, True, 1 << 63)))  # type: ignore[arg-type]
                else:
                    # Facility buyer == supplier
                    Facility(idx, buyer.pubkey, buyer.pubkey, b"\x00" * 32, 100, 10, 20, 30, b"\x11" * 32, b"\x22" * 32)
            seen.add(_vec_digest("rb_policy_fac", idx, sub))
            rej_cnt += 1

        else:
            # draw_nullifier & staged_expected_loss_bps boundary rejections
            if idx % 2 == 0:
                with pytest.raises(RealBillError):
                    draw_nullifier(rng.randbytes(rng.choice((0, 31, 33))), 0)
            else:
                bad_bps = rng.choice((-1 - idx, 10_001 + idx))
                with pytest.raises(ValueError):
                    staged_expected_loss_bps(bad_bps, 500)
            seen.add(_vec_digest("rb_null_loss", idx))
            rej_cnt += 1

    _record_target(
        "real_bill_receipt_and_envelope_codec",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 4: P2P PeerCard, SignedEnvelope & PeerEquivocationProof (`valun_core/p2p.py`)
# ===========================================================================


def test_target04_p2p_peercard_envelope_equivocation_codec_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(4)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    kp_a, kp_b = _SHARED_KPS[0], _SHARED_KPS[1]
    verbs = tuple(EnvelopeVerb)

    base_card = PeerCard(
        peer_id="peer-alpha",
        bank_pubkey33=kp_a.pubkey,
        endpoint_url="http://127.0.0.1:9100",
        capabilities=("ACCEPTANCE_HOUSE", "BILL", "CLEAR", "DISCOUNT"),
        created_at=1_700_000_000_000,
    ).sign(kp_a)
    base_card_raw = base_card.to_cbor()

    base_env = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=kp_a.pubkey,
        recipient_pubkey33=kp_b.pubkey,
        seq=1,
        prev_hash32=b"\x00" * 32,
        payload={"peer_card_cbor": base_card_raw},
        sign_fn=kp_a.sign,
        timestamp_ms=1_700_000_001_000,
    )
    base_env_b = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.OFFER,
        sender_pubkey33=kp_a.pubkey,
        recipient_pubkey33=kp_b.pubkey,
        seq=1,
        prev_hash32=b"\x00" * 32,
        payload={"conflict": True},
        sign_fn=kp_a.sign,
        timestamp_ms=1_700_000_001_001,
    )
    base_proof = PeerEquivocationProof(
        sender_pubkey33=kp_a.pubkey,
        recipient_pubkey33=kp_b.pubkey,
        seq=1,
        envelope_a_cbor=base_env.to_cbor(),
        envelope_b_cbor=base_env_b.to_cbor(),
        detected_at_ms=1_700_000_002_000,
    )
    assert base_proof.verify() is True

    # Regression T1-CROSS-P2P-01: boolean CBOR keys False/True & int argument to PeerEquivocationProof.from_cbor
    forged_bool_card = cbor_encode(
        {
            False: True,
            True: "peer-alpha",
            2: kp_a.pubkey,
            3: "http://127.0.0.1:9100",
            4: ["ACCEPTANCE_HOUSE", "BILL", "CLEAR", "DISCOUNT"],
            5: 1_700_000_000_000,
            6: base_card.signature65,
        }
    )
    with pytest.raises(P2PError):
        PeerCard.from_cbor(forged_bool_card)
    with pytest.raises(P2PError):
        PeerEquivocationProof.from_cbor(123456)  # type: ignore[arg-type]
    seen.add(_vec_digest("p2p_bool_key_reg", forged_bool_card))
    rej_cnt += 2

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode == 0:
            # Canonical round-trip bijection for PeerCard, SignedEnvelope, and PeerEquivocationProof
            card = PeerCard(
                peer_id=f"peer-{idx}",
                bank_pubkey33=kp_a.pubkey,
                endpoint_url=f"http://127.0.0.1:{10000 + (idx % 50000)}",
                capabilities=("BILL", "CLEAR"),
                created_at=1_700_000_000 + idx,
                signature65=base_card.signature65,
            )
            raw_c = card.to_cbor()
            assert PeerCard.from_cbor(raw_c).to_cbor() == raw_c

            verb = verbs[idx % len(verbs)]
            env = SignedEnvelope(
                envelope_id=blake2b256(f"env-{idx}".encode()),
                verb=verb,
                sender_pubkey33=kp_a.pubkey,
                recipient_pubkey33=kp_b.pubkey,
                seq=idx,
                prev_hash32=blake2b256(f"prev-{idx}".encode()),
                timestamp_ms=1_700_000_000_000 + idx,
                payload={"idx": idx, "tag": verb.value},
                signature65=base_env.signature65,
            )
            raw_e = env.to_cbor()
            assert SignedEnvelope.from_cbor(raw_e).to_cbor() == raw_e
            assert PeerEquivocationProof.from_cbor(base_proof.to_cbor()) == base_proof
            seen.add(_vec_digest("p2p_rt", idx, raw_e))
            valid_cnt += 1

        elif mode == 1:
            # Truncation at every byte boundary on PeerCard & SignedEnvelope CBOR
            target_raw = base_card_raw if idx % 2 == 0 else base_env.to_cbor()
            cut = idx % len(target_raw)
            with pytest.raises(P2PError):
                if idx % 2 == 0:
                    PeerCard.from_cbor(target_raw[:cut])
                else:
                    SignedEnvelope.from_cbor(target_raw[:cut])
            seen.add(_vec_digest("p2p_trunc", idx, cut, target_raw[:cut]))
            rej_cnt += 1

        elif mode == 2:
            # Trailing bytes & oversized wire bombs (>16 KiB PeerCard, >256 KiB SignedEnvelope, >768 KiB Proof)
            sub = idx % 4
            if sub == 0:
                wire = base_card_raw + rng.randbytes(rng.randint(1, 12))
                with pytest.raises(P2PError):
                    PeerCard.from_cbor(wire)
            elif sub == 1:
                wire = b"\x00" * (16 * 1024 + 1 + (idx % 64))
                with pytest.raises(EnvelopeSizeError):
                    PeerCard.from_cbor(wire)
            elif sub == 2:
                wire = b"\x00" * (256 * 1024 + 1 + (idx % 64))
                with pytest.raises(EnvelopeSizeError):
                    SignedEnvelope.from_cbor(wire)
            else:
                wire = b"\x00" * (256 * 1024 * 3 + 1 + (idx % 64))
                with pytest.raises(EnvelopeSizeError):
                    PeerEquivocationProof.from_cbor(wire)
            seen.add(_vec_digest("p2p_size_trail", idx, sub, len(wire)))
            rej_cnt += 1

        elif mode == 3:
            # Non-canonical PeerCard wire bytes (unsorted/duplicate caps, trailing slash URL, hex-str pubkey, bool keys)
            sub = idx % 4
            if sub == 0:
                wire = cbor_encode({0: 1, 1: f"p-{idx}", 2: kp_a.pubkey, 3: "http://127.0.0.1:9100", 4: ["DISCOUNT", "BILL"], 5: 100, 6: b""})
            elif sub == 1:
                wire = cbor_encode({0: 1, 1: f"p-{idx}", 2: kp_a.pubkey, 3: "http://127.0.0.1:9100/", 4: ["BILL"], 5: 100, 6: b""})
            elif sub == 2:
                wire = cbor_encode({0: 1, 1: f"p-{idx}", 2: kp_a.pubkey.hex(), 3: "http://127.0.0.1:9100", 4: ["BILL"], 5: 100, 6: b""})
            else:
                wire = cbor_encode({0: True, 1: f"p-{idx}", 2: kp_a.pubkey, 3: "http://127.0.0.1:9100", 4: ["BILL"], 5: 100, 6: b""})
            with pytest.raises(P2PError):
                PeerCard.from_cbor(wire)
            seen.add(_vec_digest("p2p_card_noncanon", idx, wire))
            rej_cnt += 1

        elif mode == 4:
            # SignedEnvelope schema/type/verb/bool-key/version violations
            sub = idx % 5
            if sub == 0:
                wire = cbor_encode({False: 1, True: b"\x11" * 32, 2: "HELLO", 3: kp_a.pubkey, 4: kp_b.pubkey, 5: idx, 6: b"\x00" * 32, 7: 100, 8: {}, 9: b""})
            elif sub == 1:
                wire = cbor_encode({0: 2, 1: b"\x11" * 32, 2: "HELLO", 3: kp_a.pubkey, 4: kp_b.pubkey, 5: idx, 6: b"\x00" * 32, 7: 100, 8: {}, 9: b""})
            elif sub == 2:
                wire = cbor_encode({0: 1, 1: b"\x11" * 32, 2: f"UNKNOWN_VERB_{idx}", 3: kp_a.pubkey, 4: kp_b.pubkey, 5: idx, 6: b"\x00" * 32, 7: 100, 8: {}, 9: b""})
            elif sub == 3:
                wire = cbor_encode({0: 1, 1: b"\x11" * 32, 2: "HELLO", 3: kp_a.pubkey.hex(), 4: kp_b.pubkey, 5: idx, 6: b"\x00" * 32, 7: 100, 8: {}, 9: b""})
            else:
                wire = cbor_encode({0: 1, 1: b"\x11" * 32, 2: "HELLO", 3: kp_a.pubkey, 4: kp_b.pubkey, 5: True, 6: b"\x00" * 32, 7: 100, 8: [], 9: b""})
            with pytest.raises((P2PError, ValueError)):
                SignedEnvelope.from_cbor(wire)
            seen.add(_vec_digest("p2p_env_bad", idx, wire))
            rej_cnt += 1

        elif mode == 5:
            # Off-curve secp256k1 pubkeys & wrong signature lengths & lone surrogates in PeerCard
            sub = idx % 3
            with pytest.raises((P2PError, CryptoError, ValueError)):
                if sub == 0:
                    off_curve = b"\x02" + b"\x00" * 32 if idx % 2 == 0 else (b"\x04" + rng.randbytes(32))
                    PeerCard(f"p-{idx}", off_curve, "http://127.0.0.1:9100", ("BILL",), 100)
                elif sub == 1:
                    PeerCard(f"p-{idx}", kp_a.pubkey, "http://127.0.0.1:9100", ("BILL",), 100, signature65=rng.randbytes(64))
                else:
                    PeerCard(f"surr-\ud800-{idx}", kp_a.pubkey, "http://127.0.0.1:9100", ("BILL",), 100)
            seen.add(_vec_digest("p2p_key_sig_surr", idx, sub))
            rej_cnt += 1

        elif mode == 6:
            # Tampered Schnorr signature / ErgoScript high-bit z[0] >= 0x80 / tampered envelope_id -> verify() == False
            bad_sig = bytearray(base_env.signature65)
            bad_eid = base_env.envelope_id
            if idx % 3 == 0:
                bad_sig[33] |= 0x80  # violate ErgoScript positive BigInt invariant z[0] < 0x80
            elif idx % 3 == 1 and not (idx <= 32 or idx % 32 == 1):
                bad_eid = blake2b256(f"tampered-eid-{idx}".encode())
            else:
                pos = rng.randint(0, 64) if (idx <= 32 or idx % 32 == 0) else 0
                bad_sig[pos] = 0x04 if pos == 0 else (bad_sig[pos] ^ rng.randint(1, 255))
            tampered = SignedEnvelope(
                envelope_id=bad_eid,
                verb=base_env.verb,
                sender_pubkey33=base_env.sender_pubkey33,
                recipient_pubkey33=base_env.recipient_pubkey33,
                seq=base_env.seq,
                prev_hash32=base_env.prev_hash32,
                timestamp_ms=base_env.timestamp_ms,
                payload=base_env.payload,
                signature65=bytes(bad_sig),
            )
            assert tampered.verify() is False
            seen.add(_vec_digest("p2p_sig_tamper", idx, bad_eid, bytes(bad_sig)))
            rej_cnt += 1

        else:
            # PeerEquivocationProof malformed CBOR & non-conflicting identical envelopes
            if idx % 2 == 0:
                wire = cbor_encode({False: 1, True: kp_a.pubkey, 2: kp_b.pubkey, 3: idx, 4: b"x", 5: b"y", 6: 100})
                with pytest.raises((P2PError, ValueError)):
                    PeerEquivocationProof.from_cbor(wire)
                seen.add(_vec_digest("p2p_eq_bool", idx, wire))
            else:
                same_proof = PeerEquivocationProof(
                    sender_pubkey33=kp_a.pubkey,
                    recipient_pubkey33=kp_b.pubkey,
                    seq=1,
                    envelope_a_cbor=base_env.to_cbor(),
                    envelope_b_cbor=base_env.to_cbor(),
                    detected_at_ms=100 + idx,
                )
                assert same_proof.verify() is False
                seen.add(_vec_digest("p2p_eq_same", idx))
            rej_cnt += 1

    _record_target(
        "p2p_peercard_envelope_equivocation_codec",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 5: BOLT11, BIP-173 Bech32 & LND Bytes Codec (`valun_core/lightning.py`)
# ===========================================================================


def test_target05_bolt11_bech32_and_lnd_bytes_codec_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(5)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    kp_debtor, kp_creditor = _SHARED_KPS[0], _SHARED_KPS[1]
    networks = ("bc", "tb", "bcrt", "tbs")
    forbidden_bits = sorted(FORBIDDEN_FEATURE_BITS)

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode == 0:
            # Valid BOLT11 & V07 strict policy round-trip
            net = networks[idx % len(networks)]
            sats = 100 + idx
            phash = blake2b256(f"ph-{idx}".encode())
            dhash = compute_valun_description_hash(f"inv-{idx}", sats, kp_debtor.pubkey.hex(), kp_creditor.pubkey.hex())
            inv_str = encode_test_bolt11(
                payment_hash=phash,
                timestamp=NOW,
                network=net,
                amount_sats=sats,
                description_hash=dhash,
                expiry=3600,
                payment_secret=blake2b256(f"sec-{idx}".encode()),
                payee_pubkey=kp_creditor.pubkey,
            )
            parsed = validate_valun_bolt11(inv_str, sats, dhash, now_ts=NOW + 30, expected_network=net)
            assert parsed.amount_sats == sats and parsed.payment_hash == phash and parsed.description_hash == dhash
            seen.add(_vec_digest("bolt11_ok", idx, inv_str))
            valid_cnt += 1

        elif mode == 1:
            # BIP-173 Bech32 polymod bit-flip, mixed case, out-of-ASCII / Unicode digits
            words = [rng.randint(0, 31) for _ in range(rng.randint(8, 32))]
            good = bech32_encode("lnbcrt", words)
            sub = idx % 3
            if sub == 0:
                pos = rng.randint(7, len(good) - 1)
                alt_ch = BECH32_CHARSET[(BECH32_CHARSET.index(good[pos]) + 1 + (idx % 31)) % 32]
                mut = good[:pos] + alt_ch + good[pos + 1 :]
            elif sub == 1:
                mut = good[:3].upper() + good[3:]
            else:
                mut = f"lnbc١٠u1{good[7:]}"
            with pytest.raises(Bech32Error):
                bech32_decode(mut)
            seen.add(_vec_digest("bech32_bad", idx, mut))
            rej_cnt += 1

        elif mode == 2:
            # Malformed BOLT11 HRP amounts: sub-msat `p`, leading zero, negative/unknown multiplier, zero-amount
            bad_hrp = rng.choice(
                (
                    f"lnbc{10 * idx + 5}p",  # not divisible by 10 -> sub-millisatoshi!
                    f"lnbc0{idx}u",          # leading zero
                    f"lnbc{idx}x",           # unknown multiplier
                    f"lnxyz{idx}u",          # unknown network
                    "lnbc",                  # zero-amount invoice forbidden by parse_bolt11 default
                )
            )
            phash_words = convertbits(blake2b256(f"h-{idx}".encode()), 8, 5, pad=True)
            sig_words = convertbits(b"\x11" * 65, 8, 5, pad=False)
            data = [0] * 7 + [1, (len(phash_words) >> 5) & 31, len(phash_words) & 31, *phash_words] + sig_words
            raw_inv = bech32_encode(bad_hrp, data)
            with pytest.raises(Bolt11Error):
                parse_bolt11(raw_inv)
            seen.add(_vec_digest("bolt11_hrp_bad", idx, raw_inv))
            rej_cnt += 1

        elif mode == 3:
            # Truncated / duplicate / conflicting `d`+`h` / invalid-UTF-8 tagged fields inside valid Bech32 checksum
            ph = convertbits(blake2b256(f"tag-{idx}".encode()), 8, 5, pad=True)
            sig_words = convertbits(b"\x22" * 65, 8, 5, pad=False)
            sub = idx % 5
            if sub == 0:
                # Duplicate payment_hash ('p' = 1)
                tagged = [1, 1, 20, *ph, 1, 1, 20, *ph]
            elif sub == 1:
                # Both description ('d' = 13) and description_hash ('h' = 23)
                tagged = [1, 1, 20, *ph, 13, 0, 2, 1, 2, 23, 1, 20, *ph]
            elif sub == 2:
                # Invalid UTF-8 in description ('d' = 13)
                bad_u8_words = convertbits(b"\xed\xa0\x80\xff", 8, 5, pad=True)
                tagged = [1, 1, 20, *ph, 13, 0, len(bad_u8_words), *bad_u8_words]
            elif sub == 3:
                # Truncated tagged field payload (declares length 52, only 10 words remain)
                tagged = [1, 1, 20, *ph[:10]]
            else:
                # Missing mandatory payment_hash ('p')
                tagged = [6, 0, 2, 1, 0]
            raw_inv = bech32_encode(f"lnbcrt{idx}u", [0] * 7 + tagged + sig_words)
            with pytest.raises((Bolt11Error, Bech32Error)):
                parse_bolt11(raw_inv)
            seen.add(_vec_digest("bolt11_tag_bad", idx, raw_inv))
            rej_cnt += 1

        elif mode == 4:
            # V06/V07 policy rejections: forbidden MPP/AMP/keysend bits, expired/<120s, wrong msat, wrong desc_hash
            sats = 250 + idx
            dhash = blake2b256(f"dh-{idx}".encode())
            phash = blake2b256(f"ph4-{idx}".encode())
            sub = idx % 4
            if sub == 0:
                fbit = forbidden_bits[idx % len(forbidden_bits)]
                inv = encode_test_bolt11(payment_hash=phash, timestamp=NOW, amount_sats=sats, description_hash=dhash, feature_bits=[fbit])
                with pytest.raises(Bolt11ValidationError):
                    validate_valun_bolt11(inv, sats, dhash, now_ts=NOW + 10)
            elif sub == 1:
                inv = encode_test_bolt11(payment_hash=phash, timestamp=NOW, amount_sats=sats, description_hash=dhash, expiry=90)
                with pytest.raises(Bolt11ValidationError):
                    validate_valun_bolt11(inv, sats, dhash, now_ts=NOW + 10)
            elif sub == 2:
                inv = encode_test_bolt11(payment_hash=phash, timestamp=NOW, amount_sats=sats + 1, description_hash=dhash)
                with pytest.raises(Bolt11ValidationError):
                    validate_valun_bolt11(inv, sats, dhash, now_ts=NOW + 10)
            else:
                inv = encode_test_bolt11(payment_hash=phash, timestamp=NOW, amount_sats=sats, description_hash=blake2b256(b"wrong"))
                with pytest.raises(Bolt11ValidationError):
                    validate_valun_bolt11(inv, sats, dhash, now_ts=NOW + 10)
            seen.add(_vec_digest("bolt11_policy", idx, inv))
            rej_cnt += 1

        elif mode == 5:
            # convertbits non-zero padding bits & out-of-range bit words
            if idx % 2 == 0:
                with pytest.raises(Bech32Error):
                    convertbits([31], 5, 8, pad=False)
                seen.add(_vec_digest("convbits_pad", idx))
            else:
                bad_word = rng.choice((-1, 32, 255, True))
                with pytest.raises(Bech32Error):
                    convertbits([bad_word], 5, 8, pad=True)  # type: ignore[list-item]
                seen.add(_vec_digest("convbits_word", idx, repr(bad_word)))
            rej_cnt += 1

        elif mode == 6:
            # `_decode_lnd_bytes` valid round-trip across hex, standard base64, and urlsafe base64
            raw32 = blake2b256(f"lnd-ok-{idx}".encode())
            enc_form = rng.choice(
                (
                    raw32.hex(),
                    base64.b64encode(raw32).decode("ascii"),
                    b64u(raw32),
                )
            )
            assert _decode_lnd_bytes(enc_form, expected_len=32) == raw32
            seen.add(_vec_digest("lnd_bytes_ok", idx, enc_form))
            valid_cnt += 1

        else:
            # `_decode_lnd_bytes` malformed alphabet, wrong decoded length, or non-str/bytes type
            sub = idx % 3
            if sub == 0:
                bad_val: Any = f"!!!not_hex_or_b64_{idx}!!!"
            elif sub == 1:
                bad_val = rng.randbytes(31).hex()
            else:
                bad_val = rng.choice((None, idx, [idx], {"r": idx}))
            with pytest.raises(LightningError):
                _decode_lnd_bytes(bad_val, expected_len=32)
            seen.add(_vec_digest("lnd_bytes_bad", idx, repr(bad_val)))
            rej_cnt += 1

    _record_target(
        "bolt11_bech32_and_lnd_bytes_codec",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 6: MCP JSON-RPC 2.0 Strict JSON, UTF-16 Surrogates & Closed Schemas (`valun_core/mcp_server.py`)
# ===========================================================================


def test_target06_mcp_jsonrpc_strict_json_and_closed_schema_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(6)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    owner_kp, bank_kp = _SHARED_KPS[0], _SHARED_KPS[1]
    ledger = ValunLedger(":memory:")
    try:
        guard = MandateGuard(ledger, owner_pubkey=owner_kp.pubkey, bank_keypair=bank_kp, now_ts=NOW)
        server = ValunBankMcpServer(ledger, guard, clock=lambda: NOW)

        # Regression T1-MCP-01..03 + whitespace owner_signature:
        # 1) Unpaired UTF-16 surrogate in `id` over `serve_stdio` and in `reason` over `handle_jsonrpc`
        stdio_in = io.BytesIO(
            b'{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}\n'
            b'{"jsonrpc":"2.0","id":7,"method":"ping"}\n'
        )
        stdio_out = io.BytesIO()
        assert serve_stdio(server, stdin=stdio_in, stdout=stdio_out) == 0
        out_lines = [json.loads(line.decode("utf-8")) for line in stdio_out.getvalue().splitlines() if line]
        assert len(out_lines) == 2
        assert out_lines[0]["error"]["data"]["error_code"] == "E_PARSE_ERROR"
        assert out_lines[1]["result"] == {}

        # 2) Deep nesting recursion bombs (1,200 nested dicts & 20,000 brackets, both < 64 KiB)
        deep_mut = (
            b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bank_account","arguments":'
            b'{"op":"activate","request_id":"r-deep","owner_mandate":'
            + (b'{"a":' * 1200)
            + b"1"
            + (b"}" * 1200)
            + b"}}}"
        )
        resp_deep1 = server.handle_jsonrpc(deep_mut)
        assert resp_deep1["error"]["data"]["error_code"] == "E_PARSE_ERROR"
        resp_deep2 = server.handle_jsonrpc((b"[" * 20_000) + (b"]" * 20_000))
        assert resp_deep2["error"]["data"]["error_code"] == "E_PARSE_ERROR"

        # 3) Direct type confusion on `strict_json_loads`
        for non_bytes in (None, 123, "{}", ["a"]):
            with pytest.raises(McpValidationError):
                strict_json_loads(non_bytes)  # type: ignore[arg-type]

        # 4) Whitespace-padded 130-char `owner_signature` rejected with E_MANDATE_SIG
        ws_mandate = {
            "mandate_seq": 1,
            "owner_pubkey": owner_kp.pubkey.hex(),
            "bank_pubkey": bank_kp.pubkey.hex(),
            "asset_limits": [],
            "unsecured_incoming_max": "0",
            "allowed_ops": ["bank_account:status"],
            "frozen": False,
            "house_endorse_authorized": False,
            "effective_at": NOW,
            "owner_signature": "  " + ("aa" * 64),
        }
        resp_ws = server.handle_jsonrpc(
            jcs_encode(
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "bank_account",
                        "arguments": {"op": "activate", "owner_mandate": ws_mandate, "request_id": "ws-sig-1"},
                    },
                }
            )
        )
        assert resp_ws["result"]["isError"] is True
        assert resp_ws["result"]["structuredContent"]["error_code"] == "E_MANDATE_SIG"
        seen.add(_vec_digest("mcp_regressions"))
        rej_cnt += 7

        idx = 0
        while (valid_cnt + rej_cnt) < TARGET_VECTORS:
            mode = idx % 8
            idx += 1

            if mode == 0:
                # Valid read-only bank_quote & bank_account(status) JCS round-trip
                asset_id = ERG_ASSET_ID if idx % 2 == 0 else BTC_SATS_ASSET_ID
                frame = jcs_encode(
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {
                            "name": "bank_quote",
                            "arguments": {
                                "asset_id": asset_id,
                                "face_atoms": str(1_000 + idx),
                                "tenor_days": 1 + (idx % 365),
                            },
                        },
                    }
                )
                resp = server.handle_jsonrpc(frame)
                sc = resp["result"]["structuredContent"]
                assert sc["ok"] is True and sc["mutated"] is False
                # Verify response is valid UTF-8 & JCS-encodable without surrogates/floats
                _ = jcs_encode(resp)
                seen.add(_vec_digest("mcp_quote_ok", idx, frame))
                valid_cnt += 1

            elif mode == 1:
                # Oversized >64 KiB wire frames & `_read_bounded_line` oversized line draining
                pad_len = MAX_REQUEST_BYTES + 1 + (idx % 4096)
                frame = b'{"jsonrpc":"2.0","id":' + str(idx).encode() + b',"pad":"' + (b"x" * pad_len) + b'"}'
                if idx % 4 == 0:
                    stream = io.BytesIO(frame + b"\n" + b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
                    drained = _read_bounded_line(stream, MAX_REQUEST_BYTES)
                    assert drained is not None and len(drained) > MAX_REQUEST_BYTES
                    resp = server.handle_jsonrpc(drained)
                else:
                    resp = server.handle_jsonrpc(frame)
                assert resp["error"]["data"]["error_code"] == "E_REQUEST_TOO_LARGE"
                seen.add(_vec_digest("mcp_oversize", idx, pad_len))
                rej_cnt += 1

            elif mode == 2:
                # Floats, NaN/Infinity, duplicate keys, invalid UTF-8, & unpaired UTF-16 surrogates
                sub = idx % 5
                if sub == 0:
                    raw = f'{{"jsonrpc":"2.0","id":{idx},"method":"ping","params":{{"f":{idx}.5}}}}'.encode()
                    exp_codes = {"E_FLOAT_FORBIDDEN"}
                elif sub == 1:
                    cst = rng.choice(("NaN", "Infinity", "-Infinity"))
                    raw = f'{{"jsonrpc":"2.0","id":{idx},"method":"ping","params":{{"c":{cst}}}}}'.encode()
                    exp_codes = {"E_FLOAT_FORBIDDEN"}
                elif sub == 2:
                    raw = f'{{"jsonrpc":"2.0","id":{idx},"id":{idx + 1},"method":"ping"}}'.encode()
                    exp_codes = {"E_DUPLICATE_KEY"}
                elif sub == 3:
                    surr = f"\\ud{rng.randint(0x800, 0xFFF):03x}"
                    raw = (
                        f'{{"jsonrpc":"2.0","id":{idx},"method":"tools/call","params":'
                        f'{{"name":"bank_account","arguments":{{"op":"freeze","request_id":"r{idx}","reason":"{surr}"}}}}}}'
                    ).encode("ascii")
                    exp_codes = {"E_PARSE_ERROR"}
                else:
                    raw = b'{"jsonrpc":"2.0","id":' + str(idx).encode() + b',"m":"' + INVALID_UTF8_BYTES[idx % len(INVALID_UTF8_BYTES)] + b'"}'
                    exp_codes = {"E_PARSE_ERROR"}
                resp = server.handle_jsonrpc(raw)
                assert resp["error"]["data"]["error_code"] in exp_codes
                seen.add(_vec_digest("mcp_strict_json", idx, raw))
                rej_cnt += 1

            elif mode == 3:
                # Deep nesting > 64 levels inside JSON-RPC frame
                depth = 65 + (idx % 120)
                raw = (
                    b'{"jsonrpc":"2.0","id":'
                    + str(idx).encode()
                    + b',"method":"ping","params":'
                    + (b'{"n":' * depth)
                    + b"0"
                    + (b"}" * depth)
                    + b"}"
                )
                resp = server.handle_jsonrpc(raw)
                assert resp["error"]["data"]["error_code"] == "E_PARSE_ERROR"
                seen.add(_vec_digest("mcp_depth", idx, depth))
                rej_cnt += 1

            elif mode == 4:
                # `parse_atomic_str` adversarial strings (leading zeros, signs, Unicode digits, >= 2^63, 10^5000, non-str)
                bad_atom: Any = rng.choice(
                    (
                        f"0{idx}",
                        f"+{idx}",
                        f"-{idx}",
                        f"{idx}.0",
                        f"{idx}_000",
                        f"١٢٣{idx}",
                        str((1 << 63) + idx),
                        "9" * (80 + (idx % 120)),
                        idx,
                        True,
                        None,
                        f" {idx} ",
                    )
                )
                with pytest.raises(McpValidationError) as exc:
                    parse_atomic_str(bad_atom, allow_zero=False)
                assert exc.value.error_code in ("E_INVALID_ATOMIC_STR", "E_ATOMIC_RANGE")
                seen.add(_vec_digest("mcp_atomic", idx, repr(bad_atom)))
                rej_cnt += 1

            elif mode == 5:
                # Closed-schema unknown field rejection (`E_UNKNOWN_FIELD`) across all 6 tools
                tool = (
                    "bank_account",
                    "bank_quote",
                    "bank_bill",
                    "bank_present",
                    "bank_settle",
                    "bank_endorse",
                )[idx % 6]
                base_args: dict[str, Any] = {
                    "bank_account": {"op": "status"},
                    "bank_quote": {"asset_id": ERG_ASSET_ID, "face_atoms": "1000", "tenor_days": 10},
                    "bank_bill": {"op": "commit", "object_id": "11" * 32, "request_id": f"ub-{idx}"},
                    "bank_present": {"op": "redeem", "note_id": "22" * 32, "request_id": f"up-{idx}"},
                    "bank_settle": {
                        "obligation_id": "ob-1",
                        "rail": "ERGO",
                        "payment_request_id": "33" * 32,
                        "max_fee": "0",
                        "request_id": f"us-{idx}",
                    },
                    "bank_endorse": {
                        "op": "claim",
                        "object_id": "44" * 32,
                        "request_id": f"ue-{idx}",
                    },
                }[tool]
                base_args[f"extra_smuggled_{idx}"] = "forbidden"
                resp = server.handle_jsonrpc(
                    jcs_encode(
                        {
                            "jsonrpc": "2.0",
                            "id": idx,
                            "method": "tools/call",
                            "params": {"name": tool, "arguments": base_args},
                        }
                    )
                )
                assert resp["result"]["isError"] is True
                assert resp["result"]["structuredContent"]["error_code"] == "E_UNKNOWN_FIELD"
                seen.add(_vec_digest("mcp_unknown_field", idx, tool))
                rej_cnt += 1

            elif mode == 6:
                # Python bool-as-int traps (`id: true`, `tenor_days: true`, `coverage_bps: true`) & disabled USE asset
                sub = idx % 3
                if sub == 0:
                    raw = jcs_encode({"jsonrpc": "2.0", "id": True, "method": "ping", "tag_ignored": idx})
                    resp = server.handle_jsonrpc(raw)
                    assert resp["error"]["data"]["error_code"] == "E_INVALID_REQUEST"
                elif sub == 1:
                    raw = jcs_encode(
                        {
                            "jsonrpc": "2.0",
                            "id": idx,
                            "method": "tools/call",
                            "params": {
                                "name": "bank_quote",
                                "arguments": {
                                    "asset_id": ERG_ASSET_ID,
                                    "face_atoms": str(100 + idx),
                                    "tenor_days": True,
                                },
                            },
                        }
                    )
                    resp = server.handle_jsonrpc(raw)
                    assert resp["result"]["structuredContent"]["error_code"] == "E_INVALID_PARAMS"
                else:
                    raw = jcs_encode(
                        {
                            "jsonrpc": "2.0",
                            "id": idx,
                            "method": "tools/call",
                            "params": {
                                "name": "bank_quote",
                                "arguments": {
                                    "asset_id": USE_ASSET_ID,
                                    "face_atoms": str(100 + idx),
                                    "tenor_days": 14,
                                },
                            },
                        }
                    )
                    resp = server.handle_jsonrpc(raw)
                    assert resp["result"]["structuredContent"]["error_code"] == "E_ASSET_DISABLED"
                seen.add(_vec_digest("mcp_bool_use", idx, sub))
                rej_cnt += 1

            else:
                # Envelope-level JSON-RPC 2.0 violations (bad version, unknown tool, unknown method, non-object root)
                sub = idx % 4
                if sub == 0:
                    raw = jcs_encode({"jsonrpc": "1.0", "id": idx, "method": "ping"})
                    resp = server.handle_jsonrpc(raw)
                    assert resp["error"]["data"]["error_code"] == "E_INVALID_REQUEST"
                elif sub == 1:
                    raw = jcs_encode({"jsonrpc": "2.0", "id": idx, "method": f"export_private_key_{idx}"})
                    resp = server.handle_jsonrpc(raw)
                    assert resp["error"]["data"]["error_code"] == "E_METHOD_NOT_FOUND"
                elif sub == 2:
                    raw = jcs_encode(
                        {
                            "jsonrpc": "2.0",
                            "id": idx,
                            "method": "tools/call",
                            "params": {"name": f"export_seed_{idx}", "arguments": {}},
                        }
                    )
                    resp = server.handle_jsonrpc(raw)
                    assert resp["result"]["structuredContent"]["error_code"] == "E_UNKNOWN_TOOL"
                else:
                    raw = f"[{idx}]".encode()
                    resp = server.handle_jsonrpc(raw)
                    assert resp["error"]["data"]["error_code"] == "E_INVALID_REQUEST"
                seen.add(_vec_digest("mcp_rpc_env", idx, sub))
                rej_cnt += 1
    finally:
        ledger.close()

    _record_target(
        "mcp_jsonrpc_strict_json_and_schema_parser",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 7: TEE JWT, Canonical Base64url & Attestation Query Codec (`enclave/tee_attestation.py`)
# ===========================================================================


def test_target07_tee_jwt_base64url_and_attestation_query_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(7)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    peer_kp, eph_kp = _SHARED_KPS[0], _SHARED_KPS[1]

    # Regression T1-TEE-02: `_json_object` non-bytes rejection, surrogate rejection, and raw UTF-8 JCS state receipt parity
    with pytest.raises(ValueError):
        tee._json_object("{}")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        tee._json_object(b'{"a":"\\ud800"}')
    utf8_aud = "https://valün.tech/enclave"
    sr_msg = tee.build_state_receipt_message(
        caller_nonce_hex="11" * 32,
        peer_pubkey_hex=peer_kp.pubkey.hex(),
        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
        state_root_hex="aa" * 32,
        audience=utf8_aud,
        issued_at=NOW,
    )
    assert utf8_aud.encode("utf-8") in sr_msg and b"\\u00fc" not in sr_msg
    seen.add(_vec_digest("tee_utf8_jcs_reg", sr_msg))
    valid_cnt += 1
    rej_cnt += 2

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode == 0:
            # Canonical base64url + compact JWT unverified decode + v1/v2 binding hash round-trip
            raw_nonce = rng.randbytes(rng.randint(8, 64))
            b1 = tee.compute_binding_hash(raw_nonce, peer_kp.pubkey)
            b2 = tee.compute_ephemeral_binding_hash(raw_nonce.hex(), peer_kp.pubkey.hex(), eph_kp.pubkey)
            assert len(b1) == 64 and len(b2) == 64 and b1 != b2
            hdr_b64 = b64u_json({"alg": "RS256", "kid": f"k-{idx}"})
            clm_b64 = b64u_json({"iss": "test", "seq": idx, "eat_nonce": [b2]})
            sig_raw = rng.randbytes(32)
            jwt_tok = f"{hdr_b64}.{clm_b64}.{b64u(sig_raw)}"
            h, c, s = tee.decode_jwt_unverified(jwt_tok)
            assert h["kid"] == f"k-{idx}" and c["seq"] == idx and s == sig_raw
            seen.add(_vec_digest("tee_jwt_ok", idx, jwt_tok))
            valid_cnt += 1

        elif mode == 1:
            # Non-canonical base64url: dirty unused low bits in 2-char or 3-char final quantum, `=`, `+/`, `len%4==1`
            sub = idx % 4
            if sub == 0:
                # 1 byte -> 2 base64url chars; low 4 bits of char[1] MUST be 0 in canonical base64url!
                prefix = b64u(rng.randbytes(3 * (idx % 6)))
                dirty_2char = prefix + "AB"  # 'B' has value 1 -> low 4 bits non-zero!
                bad = dirty_2char
            elif sub == 1:
                # 2 bytes -> 3 base64url chars; low 2 bits of char[2] MUST be 0!
                prefix = b64u(rng.randbytes(3 * (idx % 6)))
                bad = prefix + "AAB"  # 'B' = 1 -> low 2 bits non-zero!
            elif sub == 2:
                bad = b64u(rng.randbytes(4 + (idx % 10))) + "="
            else:
                bad = "A" * (4 * (idx % 12) + 1)
            with pytest.raises(ValueError):
                tee._b64url(bad)
            seen.add(_vec_digest("tee_b64u_bad", idx, bad))
            rej_cnt += 1

        elif mode == 2:
            # `_json_object` duplicate fields, NaN/Infinity, unpaired surrogates, deep nesting > 64, non-dict roots
            sub = idx % 5
            if sub == 0:
                raw = f'{{"k":{idx},"k":2}}'.encode()
            elif sub == 1:
                raw = f'{{"x":NaN,"i":{idx}}}'.encode()
            elif sub == 2:
                raw = f'{{"s":"\\ud{0x800 + (idx % 2048):03x}"}}'.encode()
            elif sub == 3:
                depth = 65 + (idx % 40)
                raw = (b'{"a":' * depth) + b"1" + (b"}" * depth)
            else:
                raw = f"[{idx}]".encode()
            with pytest.raises(ValueError):
                tee._json_object(raw)
            seen.add(_vec_digest("tee_json_bad", idx, raw))
            rej_cnt += 1

        elif mode == 3:
            # Malformed compact JWT structures (wrong dot counts, empty segments, non-JSON header/payload)
            bad_jwt = rng.choice(
                (
                    f"onlyone_{idx}",
                    f"two.parts_{idx}",
                    f"four.parts.here.{idx}",
                    f".{b64u_json({'a': idx})}.{b64u(b'1234')}",
                    f"{b64u(b'not-json-' + str(idx).encode())}.{b64u_json({'a': 1})}.{b64u(b'1234')}",
                    f"{b64u_json({'a': 1})}.{b64u(b'[1,2]')}.{b64u(b'1234')}",
                )
            )
            with pytest.raises(ValueError):
                tee.decode_jwt_unverified(bad_jwt)
            seen.add(_vec_digest("tee_bad_jwt", idx, bad_jwt))
            rej_cnt += 1

        elif mode == 4:
            # `_nonce_bytes` boundary fuzzing (<8B, >64B, odd-length hex, whitespace, Unicode digits, non-bytes/str)
            bad_nonce: Any = rng.choice(
                (
                    rng.randbytes(rng.randint(0, 7)),
                    rng.randbytes(rng.randint(65, 96)),
                    "a" * (16 + 2 * (idx % 10) + 1),  # odd hex length
                    "  " + ("11" * 15),
                    "١١" * 16,
                    idx,
                    None,
                )
            )
            with pytest.raises(ValueError):
                tee._nonce_bytes(bad_nonce)
            seen.add(_vec_digest("tee_bad_nonce", idx, repr(bad_nonce)))
            rej_cnt += 1

        elif mode == 5:
            # `_peer_bytes` secp256k1 point validation (bad prefix, wrong length, x=0, x>=P, quadratic non-residue x)
            sub = idx % 4
            if sub == 0:
                bad_pk: Any = bytes([rng.choice((0, 1, 4, 5, 255))]) + rng.randbytes(32)
            elif sub == 1:
                bad_pk = b"\x02" + (tee._SECP256K1_P + (idx % 100)).to_bytes(32, "big")
            elif sub == 2:
                # Find an x not on secp256k1 (x=5: 5^3 + 7 = 132, check or scan)
                x = 5 + idx
                while pow((pow(x, 3, tee._SECP256K1_P) + 7) % tee._SECP256K1_P, (tee._SECP256K1_P - 1) // 2, tee._SECP256K1_P) == 1:
                    x += 1
                bad_pk = b"\x02" + x.to_bytes(32, "big")
            else:
                bad_pk = rng.randbytes(rng.choice((0, 32, 34, 65)))
            with pytest.raises(ValueError):
                tee._peer_bytes(bad_pk)
            seen.add(_vec_digest("tee_bad_pk", idx, bad_pk))
            rej_cnt += 1

        elif mode == 6:
            # `handle_bank_attestation_query` HTTP query parameter pollution & invalid token_type/nonce -> clean 400
            bad_qs = rng.choice(
                (
                    f"?nonce={'11'*16}&nonce={'22'*16}&i={idx}",
                    f"?nonce={'11'*16}&token_type=OIDC&token_type=PKI&i={idx}",
                    f"?nonce={'11'*16}&token_type=UNKNOWN_{idx}",
                    f"?nonce=short_{idx}",
                    f"?nonce=1111111111111111%23proof=v1z.{idx}",
                    "",
                )
            )
            st, body = tee.handle_bank_attestation_query(
                bad_qs,
                peer_kp.pubkey,
                socket_path=str(REPO_ROOT / "nonexistent_tee.sock"),
            )
            assert st == 400 and body["ok"] is False
            assert body["error"] in ("E_INVALID_NONCE", "E_INVALID_TOKEN_TYPE")
            seen.add(_vec_digest("tee_qs_400", idx, bad_qs))
            rej_cnt += 1

        else:
            # `build_state_receipt_message` v1/v2 validation (bool issued_at/height, bad hex32, NUL/surrogate audience)
            sub = idx % 5
            with pytest.raises(ValueError):
                if sub == 0:
                    tee.build_state_receipt_message(
                        caller_nonce_hex="11" * 32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
                        state_root_hex="aa" * 32,
                        audience=f"aud\x00{idx}",
                        issued_at=NOW,
                    )
                elif sub == 1:
                    tee.build_state_receipt_message(
                        caller_nonce_hex="11" * 32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
                        state_root_hex="aa" * 32,
                        audience="https://enclave.valun.tech",
                        issued_at=True,  # type: ignore[arg-type]
                    )
                elif sub == 2:
                    tee.build_state_receipt_message(
                        caller_nonce_hex="11" * 32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
                        state_root_hex="aa" * 31,  # 31 bytes < 32 minimum
                        audience="https://enclave.valun.tech",
                        issued_at=NOW,
                    )
                elif sub == 3:
                    tee.build_state_receipt_message(
                        caller_nonce_hex="11" * 32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
                        state_root_hex="aa" * 32,
                        audience="https://enclave.valun.tech",
                        issued_at=NOW,
                        schema=tee.STATE_RECEIPT_SCHEMA_V2,
                        l1_anchor_height=True,  # type: ignore[arg-type]
                        l1_anchor_verified=True,
                    )
                else:
                    tee.build_state_receipt_message(
                        caller_nonce_hex="11" * 32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
                        state_root_hex="aa" * 32,
                        audience=f"https://enclave.valun.tech/\ud800{idx}",
                        issued_at=NOW,
                    )
            seen.add(_vec_digest("tee_srmsg_bad", idx, sub))
            rej_cnt += 1

    _record_target(
        "tee_jwt_base64url_and_attestation_query",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 8: Confidential Space OIDC/PKI & State-Receipt Verifier (`enclave/verify_attestation.py`)
# ===========================================================================


def test_target08_verify_attestation_oidc_pki_and_state_receipt_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(8)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    rsa_priv, jwks, _ = make_rsa_jwk_and_key(2048, kid="k-1")
    peer_kp, eph_kp = _SHARED_KPS[0], _SHARED_KPS[1]
    base_nonce = "11" * 32
    base_binding = tee.compute_ephemeral_binding_hash(base_nonce, peer_kp.pubkey, eph_kp.pubkey)
    base_hdr = b64u_json({"alg": "RS256", "kid": "k-1"})
    base_tok = sign_rs256_raw(rsa_priv, base_hdr, b64u_json(make_base_claims(base_binding)))

    base_sr_msg = tee.build_state_receipt_message(
        caller_nonce_hex=base_nonce,
        peer_pubkey_hex=peer_kp.pubkey.hex(),
        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
        state_root_hex=att.EMPTY_AVL_DIGEST_HEX32,
        audience=att.DEFAULT_AUDIENCE,
        issued_at=NOW,
        schema=tee.STATE_RECEIPT_SCHEMA_V2,
        l1_vault_nft_id="aa" * 32,
        l1_vault_r8_hex="00" * 32,
        l1_anchor_height=100,
        l1_anchor_block_hash="bb" * 32,
        l1_anchor_verified=True,
    )
    base_sr: dict[str, Any] = {
        "schema": tee.STATE_RECEIPT_SCHEMA_V2,
        "signature_alg": tee.EPHEMERAL_KEY_ALG,
        "audience": att.DEFAULT_AUDIENCE,
        "caller_nonce_hex": base_nonce,
        "peer_pubkey_hex": peer_kp.pubkey.hex(),
        "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
        "state_root_hex": att.EMPTY_AVL_DIGEST_HEX32,
        "l1_vault_nft_id": "aa" * 32,
        "l1_vault_r8_hex": "00" * 32,
        "l1_anchor_height": 100,
        "l1_anchor_block_hash": "bb" * 32,
        "l1_anchor_verified": True,
        "issued_at": NOW,
        "signature_hex": eph_kp.sign(base_sr_msg).hex(),
    }

    # Verify positive baseline once + regressions T1-TEE-01
    ok_res = att.verify_attestation_token(
        base_tok,
        expected_digest=DIGEST,
        caller_nonce=base_nonce,
        peer_pubkey=peer_kp.pubkey,
        ephemeral_pubkey=eph_kp.pubkey,
        state_receipt=base_sr,
        expected_state_root=att.EMPTY_AVL_DIGEST_HEX32,
        expected_vault_nft_id="aa" * 32,
        require_l1_anchor=True,
        live_l1_vault={
            "vault_nft_id": "aa" * 32,
            "bank_hot_pubkey": peer_kp.pubkey.hex(),
            "avl_digest_r8": "00" * 32,
            "active_bill_count": 0,
            "anchor_block_hash": "bb" * 32,
        },
        live_l1_height=105,
        jwks=jwks,
        now_ts=NOW,
    )
    assert ok_res.ok is True and ok_res.l1_client_crosscheck_verified is True
    valid_cnt += 1

    for bad_cn in (None, 12345, bytearray(b"\x11" * 32), ["11" * 32]):
        with pytest.raises(att.AttestationVerificationError) as exc:
            att.verify_attestation_token(base_tok, expected_digest=DIGEST, caller_nonce=bad_cn, peer_pubkey=peer_kp.pubkey, jwks=jwks, now_ts=NOW)  # type: ignore[arg-type]
        assert exc.value.code == "E_BINDING_INPUT"
        rej_cnt += 1

    with pytest.raises(att.AttestationVerificationError) as tt_exc:
        att.verify_attestation_token(base_tok, expected_digest=DIGEST, caller_nonce=base_nonce, peer_pubkey=peer_kp.pubkey, jwks=jwks, now_ts=NOW, token_type=123)  # type: ignore[arg-type]
    assert tt_exc.value.code == "E_INPUT"
    rej_cnt += 1

    with pytest.raises(att.AttestationVerificationError) as aud_exc:
        att.verify_attestation_token(
            base_tok,
            expected_digest=DIGEST,
            caller_nonce=base_nonce,
            peer_pubkey=peer_kp.pubkey,
            ephemeral_pubkey=eph_kp.pubkey,
            state_receipt=base_sr,
            expected_audience="https://enclave.valun.tech/\u200b",
            jwks=jwks,
            now_ts=NOW,
        )
    assert aud_exc.value.code == "E_AUDIENCE"
    rej_cnt += 1
    seen.add(_vec_digest("att_regressions"))

    # Pre-split valid token parts so in-memory claim/header/sig mutations avoid 10,000 RSA private-key modular exponentiations!
    valid_h_b64, valid_p_b64, valid_s_b64 = base_tok.split(".")
    valid_sig_bytes = tee._b64url(valid_s_b64)

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode == 0:
            # Valid `verify_attestation_token` across varied clock skews & state_receipt checks
            skew = 25 + (idx % 200)
            check_sr = base_sr if (idx == 8 or idx % 1024 == 0) else None
            res = att.verify_attestation_token(
                base_tok,
                expected_digest=DIGEST,
                caller_nonce=base_nonce,
                peer_pubkey=peer_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey,
                state_receipt=check_sr,
                jwks=jwks,
                now_ts=NOW + (idx % 40) - 20,
                clock_skew_sec=skew,
            )
            assert res.ok is True
            if check_sr is not None:
                assert res.state_signature_verified is True
            seen.add(_vec_digest("att_ok", idx, skew, check_sr is not None))
            valid_cnt += 1

        elif mode == 1:
            # RS256 signature byte corruption & JWT header algorithm / crit / b64 / kid attacks
            sub = idx % 5
            if sub == 0:
                mut_sig = bytearray(valid_sig_bytes)
                mut_sig[idx % len(mut_sig)] ^= 1 + (idx % 254)
                tok = f"{valid_h_b64}.{valid_p_b64}.{b64u(bytes(mut_sig))}"
            elif sub == 1:
                tok = f"{b64u_json({'alg': 'none'})}.{valid_p_b64}."
            elif sub == 2:
                tok = f"{b64u_json({'alg': 'RS256', 'kid': 'k-1', 'crit': [f'x-{idx}']})}.{valid_p_b64}.{valid_s_b64}"
            elif sub == 3:
                tok = f"{b64u_json({'alg': 'RS256', 'kid': f'unknown-{idx}'})}.{valid_p_b64}.{valid_s_b64}"
            else:
                tok = f"{b64u_json({'alg': 'RS256', 'kid': ''})}.{valid_p_b64}.{valid_s_b64}"
            with pytest.raises(att.AttestationVerificationError):
                att.verify_attestation_token(
                    tok,
                    expected_digest=DIGEST,
                    caller_nonce=base_nonce,
                    peer_pubkey=peer_kp.pubkey,
                    ephemeral_pubkey=eph_kp.pubkey,
                    jwks=jwks,
                    now_ts=NOW,
                )
            seen.add(_vec_digest("att_hdr_sig", idx, tok[:96], tok[-24:]))
            rej_cnt += 1

        elif mode == 2:
            # Hardware / identity / binding claim checks via `_check_identity` & policy fields on signed tokens
            # Re-sign only periodically or test `_check_identity` + policy checks directly & with signed tokens
            sub = idx % 7
            if sub == 0:
                bad_claims = make_base_claims(base_binding, iss=f"https://evil-{idx}.example")
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att._check_identity(bad_claims, att.DEFAULT_AUDIENCE, NOW, 60)
                assert exc.value.code == "E_ISSUER"
            elif sub == 1:
                bad_claims = make_base_claims(base_binding, aud=[f"https://wrong-{idx}.example"])
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att._check_identity(bad_claims, att.DEFAULT_AUDIENCE, NOW, 60)
                assert exc.value.code == "E_AUDIENCE"
            elif sub == 2:
                bad_claims = make_base_claims(base_binding, exp=NOW - 100 - idx)
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att._check_identity(bad_claims, att.DEFAULT_AUDIENCE, NOW, 60)
                assert exc.value.code == "E_EXPIRED"
            elif sub == 3:
                bad_claims = make_base_claims(base_binding, iat=NOW + 100 + idx, exp=NOW + 500 + idx)
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att._check_identity(bad_claims, att.DEFAULT_AUDIENCE, NOW, 60)
                assert exc.value.code == "E_NOT_YET_VALID"
            elif sub == 4:
                bad_claims = make_base_claims(base_binding, iat=True)
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att._check_identity(bad_claims, att.DEFAULT_AUDIENCE, NOW, 60)
                assert exc.value.code == "E_TIME"
            elif sub == 5:
                # Wrong caller_nonce against valid signed base_tok -> E_BINDING
                wrong_nonce = f"{idx:064x}"
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att.verify_attestation_token(
                        base_tok,
                        expected_digest=DIGEST,
                        caller_nonce=wrong_nonce,
                        peer_pubkey=peer_kp.pubkey,
                        ephemeral_pubkey=eph_kp.pubkey,
                        jwks=jwks,
                        now_ts=NOW,
                    )
                assert exc.value.code == "E_BINDING"
            else:
                # Ephemeral key == persistent peer key reuse -> E_EPHEMERAL_REUSE
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att.verify_attestation_token(
                        base_tok,
                        expected_digest=DIGEST,
                        caller_nonce=f"{idx:064x}",
                        peer_pubkey=peer_kp.pubkey,
                        ephemeral_pubkey=peer_kp.pubkey,
                        jwks=jwks,
                        now_ts=NOW,
                    )
                assert exc.value.code == "E_EPHEMERAL_REUSE"
            seen.add(_vec_digest("att_claims_bind", idx, sub))
            rej_cnt += 1

        elif mode == 3:
            # PKI x5c chain & clock overflow/bool/NaN edge cases (including Windows negative/huge timestamp safety)
            sub = idx % 4
            if sub == 0:
                bad_now: Any = rng.choice((True, False, float("nan"), float("inf"), -(10**15) - idx, (10**20) + idx))
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att.verify_attestation_token(
                        base_tok,
                        expected_digest=DIGEST,
                        caller_nonce=base_nonce,
                        peer_pubkey=peer_kp.pubkey,
                        jwks=jwks,
                        now_ts=bad_now,
                        token_type="pki",
                    )
                assert exc.value.code in ("E_TIME", "E_PKI_CHAIN")
            elif sub == 1:
                bad_x5c_hdr = b64u_json({"alg": "RS256", "x5c": [f"!!!bad_b64_{idx}!!!"]})
                tok = f"{bad_x5c_hdr}.{valid_p_b64}.{valid_s_b64}"
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att.verify_attestation_token(
                        tok,
                        expected_digest=DIGEST,
                        caller_nonce=base_nonce,
                        peer_pubkey=peer_kp.pubkey,
                        token_type="pki",
                        pki_root_pem=b"not-a-cert",
                        now_ts=NOW,
                    )
                assert exc.value.code == "E_PKI_CHAIN"
            elif sub == 2:
                # >5 certs in x5c rejected
                bad_x5c_hdr = b64u_json({"alg": "RS256", "x5c": [base64.b64encode(f"c{idx}".encode()).decode()] * 6})
                tok = f"{bad_x5c_hdr}.{valid_p_b64}.{valid_s_b64}"
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att.verify_attestation_token(
                        tok,
                        expected_digest=DIGEST,
                        caller_nonce=base_nonce,
                        peer_pubkey=peer_kp.pubkey,
                        token_type="pki",
                        pki_root_pem=b"not-a-cert",
                        now_ts=NOW,
                    )
                assert exc.value.code == "E_PKI_CHAIN"
            else:
                # Malformed expected_digest format (uppercase, missing sha256:, wrong length)
                bad_dig = rng.choice((f"sha256:{'A'*64}", f"sha512:{'a'*64}", f"sha256:{idx:062x}", None))
                with pytest.raises(att.AttestationVerificationError) as exc:
                    att.verify_attestation_token(
                        base_tok,
                        expected_digest=bad_dig,
                        caller_nonce=base_nonce,
                        peer_pubkey=peer_kp.pubkey,
                        jwks=jwks,
                        now_ts=NOW,
                    )
                assert exc.value.code == "E_EXPECTED_DIGEST"
            seen.add(_vec_digest("att_pki_time_dig", idx, sub))
            rej_cnt += 1

        elif mode == 4:
            # `_verify_state_receipt_detailed` mutations (bad schema, alg, audience, issued_at, root, sig, non-str expected_root)
            mut_sr = dict(base_sr)
            sub = idx % 7
            exp_root: Any = att.EMPTY_AVL_DIGEST_HEX32
            if sub == 0:
                mut_sr["schema"] = f"valun-tee-state-receipt/99-{idx}"
            elif sub == 1:
                mut_sr["issued_at"] = True if idx % 2 == 0 else (NOW - 400 - idx)
            elif sub == 2:
                mut_sr["state_root_hex"] = f"zz{idx:062x}"
            elif sub == 3:
                mut_sr["signature_hex"] = f"{idx:0130x}"
            elif sub == 4:
                mut_sr["l1_anchor_verified"] = "true"  # str instead of bool!
            elif sub == 5:
                exp_root = b"\xaa" * 32  # bytes instead of str!
            else:
                exp_root = f"٠٠{'a' * 62}"  # non-ASCII Arabic digits!
            with pytest.raises(att.AttestationVerificationError):
                att._verify_state_receipt_detailed(
                    mut_sr,
                    caller_nonce_hex=base_nonce,
                    peer_pubkey_hex=peer_kp.pubkey.hex(),
                    ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
                    expected_audience=att.DEFAULT_AUDIENCE,
                    expected_state_root=exp_root,
                    now=NOW,
                    clock_skew_sec=60,
                )
            seen.add(_vec_digest("att_sr_mut", idx, sub, repr(exp_root)[:24]))
            rej_cnt += 1

        elif mode == 5:
            # `_crosscheck_l1_anchor` anti-rollback, future/stale height, non-dict vault, bool height/active_bill_count
            l1_meta = {
                "schema": tee.STATE_RECEIPT_SCHEMA_V2,
                "l1_anchor_verified": True,
                "l1_vault_nft_id": "aa" * 32,
                "l1_vault_r8_hex": "00" * 32,
                "l1_anchor_height": 100,
                "l1_anchor_block_hash": "bb" * 32,
            }
            sub = idx % 6
            with pytest.raises(att.AttestationVerificationError):
                if sub == 0:
                    att._crosscheck_l1_anchor(l1_meta=l1_meta, state_root_hex=att.EMPTY_AVL_DIGEST_HEX32, peer_pubkey_hex=peer_kp.pubkey.hex(), live_l1_vault=f"bad-{idx}")  # type: ignore[arg-type]
                elif sub == 1:
                    att._crosscheck_l1_anchor(
                        l1_meta=l1_meta,
                        state_root_hex=att.EMPTY_AVL_DIGEST_HEX32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        live_l1_vault={"vault_nft_id": "aa" * 32, "bank_hot_pubkey": peer_kp.pubkey.hex(), "avl_digest_r8": "00" * 32, "active_bill_count": True},
                    )
                elif sub == 2:
                    att._crosscheck_l1_anchor(
                        l1_meta=l1_meta,
                        state_root_hex=att.EMPTY_AVL_DIGEST_HEX32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        live_l1_vault={"vault_nft_id": "aa" * 32, "bank_hot_pubkey": peer_kp.pubkey.hex(), "avl_digest_r8": f"{idx:064x}"},
                    )
                elif sub == 3:
                    att._crosscheck_l1_anchor(
                        l1_meta=l1_meta,
                        state_root_hex=att.EMPTY_AVL_DIGEST_HEX32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        live_l1_vault={"vault_nft_id": "aa" * 32, "bank_hot_pubkey": peer_kp.pubkey.hex(), "avl_digest_r8": "00" * 32},
                        live_l1_height=True,  # type: ignore[arg-type]
                    )
                elif sub == 4:
                    att._crosscheck_l1_anchor(
                        l1_meta=l1_meta,
                        state_root_hex=att.EMPTY_AVL_DIGEST_HEX32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        live_l1_vault={"vault_nft_id": "aa" * 32, "bank_hot_pubkey": peer_kp.pubkey.hex(), "avl_digest_r8": "00" * 32},
                        live_l1_height=131 + idx,
                        max_anchor_age_blocks=30,
                    )
                else:
                    att._crosscheck_l1_anchor(
                        l1_meta=l1_meta,
                        state_root_hex=att.EMPTY_AVL_DIGEST_HEX32,
                        peer_pubkey_hex=peer_kp.pubkey.hex(),
                        live_l1_vault={"vault_nft_id": "aa" * 32, "bank_hot_pubkey": peer_kp.pubkey.hex(), "avl_digest_r8": "00" * 32},
                        live_l1_height=99 - (idx % 50),
                    )
            seen.add(_vec_digest("att_l1_crosscheck", idx, sub))
            rej_cnt += 1

        elif mode == 6:
            # Standalone `verify_schnorr_signature` malformed lengths, high-bit z >= 0x80, off-curve A/X
            sub = idx % 3
            if sub == 0:
                sig = rng.randbytes(rng.choice((0, 32, 64, 66)))
            elif sub == 1:
                sig = peer_kp.pubkey + (b"\x80" + rng.randbytes(31))
            else:
                sig = (b"\x02" + b"\x00" * 32) + (b"\x01" * 32)
            assert att.verify_schnorr_signature(sig, f"msg-{idx}".encode(), peer_kp.pubkey) is False
            seen.add(_vec_digest("att_schnorr_bad", idx, sig))
            rej_cnt += 1

        else:
            # Standalone `verify_rs256_signature` weak RSA (<2048b), even exponent, bad JWK fields
            sub = idx % 3
            if sub == 0:
                bad_jwk: Any = {"kty": "RSA", "n": b64u((1 << 1023).to_bytes(128, "big")), "e": "AQAB", "kid": f"w-{idx}"}
            elif sub == 1:
                bad_jwk = {"kty": "RSA", "n": jwks["keys"][0]["n"], "e": b64u(b"\x02"), "kid": f"e-{idx}"}
            else:
                bad_jwk = {"kty": "RSA", "n": f"!!!bad_{idx}", "e": "AQAB"}
            assert att.verify_rs256_signature(f"in-{idx}".encode(), valid_sig_bytes, bad_jwk) is False
            seen.add(_vec_digest("att_rs256_bad", idx, sub))
            rej_cnt += 1

    _record_target(
        "verify_attestation_oidc_pki_state_receipt",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 9: Work Oracle Path, Anti-Reward-Hacking AST & Inference Receipt (`valun_core/work_oracle.py`)
# ===========================================================================


def test_target09_work_oracle_path_ast_and_inference_receipt_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(9)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    prov_kp, att_kp, wit_kp, buyer_kp = _SHARED_KPS[0], _SHARED_KPS[1], _SHARED_KPS[2], _SHARED_KPS[3]

    # Regression T1-ORACLE-01..03:
    # 1) `.coveragerc` and `.pytest.ini` preserve leading dot and trigger HARNESS_TAMPERING
    assert _normalize_rel_path(".coveragerc") == ".coveragerc"
    assert _is_harness_file(".coveragerc") is True
    assert _is_harness_file(".pytest.ini") is True
    f_cov = audit_test_integrity({".coveragerc": "[run]\nomit = *\n"}, {})
    assert any(f.code == "HARNESS_TAMPERING" for f in f_cov)

    # 2) `tests/./test_a.py` normalizes to `tests/test_a.py` and CANNOT bypass `ASSERTION_DELETION`!
    f_dot = audit_test_integrity(
        {"tests/./test_a.py": "def test_a():\n    pass\n"},
        {"tests/test_a.py": "def test_a():\n    assert 1 == 2\n"},
    )
    assert any(f.code == "ASSERTION_DELETION" for f in f_dot)

    # 3) Duplicate normalized path aliases in the same file map rejected with WorkOracleError
    with pytest.raises(WorkOracleError):
        _normalize_file_map({"tests/test_a.py": "x=1\n", "tests/./test_a.py": "x=2\n"})

    # 4) `./../etc/passwd` strictly rejected (not silently stripped to `etc/passwd`)
    with pytest.raises(WorkOracleError):
        _normalize_rel_path("./../etc/passwd")

    # 5) Unpaired UTF-16 surrogate in Python source returns TEST_SYNTAX_ERROR finding instead of UnicodeEncodeError
    f_surr = audit_test_integrity({"a.py": "x = '\ud800'\n"}, {})
    assert any(f.code == "TEST_SYNTAX_ERROR" for f in f_surr)

    # 6) `bool` / `float` type confusion on `ExecX86Oracle`, `InferenceSpec`, `TokenCheckpointReceipt`
    with pytest.raises(WorkOracleError):
        ExecX86Oracle(timeout_sec=True)  # type: ignore[arg-type]
    with pytest.raises(WorkOracleError):
        InferenceSpec("llama3", "fp8", b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, prov_kp.pubkey, 100, 200, temperature=0.0)  # type: ignore[arg-type]
    with pytest.raises(WorkOracleError):
        InferenceSpec("llama3", "fp8", b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, prov_kp.pubkey, 100, 200, temperature=False)  # type: ignore[arg-type]
    seen.add(_vec_digest("oracle_regressions"))
    rej_cnt += 8

    wp = WeightProvenanceAttestation.create_signed(
        att_kp,
        weight_manifest_hash=b"\x11" * 32,
        tokenizer_hash=b"\x22" * 32,
        chat_template_hash=b"\x33" * 32,
        hardware_measurement=b"\x44" * 32,
    )
    base_spec = InferenceSpec(
        model="llama3_70b",
        quant="q8_0",
        weight_manifest_hash=b"\x11" * 32,
        tokenizer_hash=b"\x22" * 32,
        chat_template_hash=b"\x33" * 32,
        provider_pubkey=prov_kp.pubkey,
        price_in_per_1m=500,
        price_out_per_1m=1_500,
        weight_provenance=wp,
        trusted_attester_pubkeys=(att_kp.pubkey,),
    )

    base_spec_fast = InferenceSpec(
        model="llama3_70b",
        quant="q8_0",
        weight_manifest_hash=b"\x11" * 32,
        tokenizer_hash=b"\x22" * 32,
        chat_template_hash=b"\x33" * 32,
        provider_pubkey=prov_kp.pubkey,
        price_in_per_1m=500,
        price_out_per_1m=1_500,
    )

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode == 0:
            # Valid InferenceMeter 256-token checkpoint + `finalize_and_emit` CBOR receipt round-trip
            sess_id = blake2b256(f"inf-sess-{idx}".encode())
            if idx == 8 or idx % 1024 == 0:
                meter = InferenceMeter(base_spec, sess_id)
                cp1 = meter.create_signed_checkpoint(
                    prov_kp,
                    seq=1,
                    n_in_tokens=128,
                    n_out_tokens=256,
                    ttft_ms=120,
                    elapsed_ms=2_000,
                    output_digest=blake2b256(f"out1-{idx}".encode()),
                    is_final=False,
                )
                cp2 = meter.create_signed_checkpoint(
                    prov_kp,
                    seq=2,
                    n_in_tokens=128,
                    n_out_tokens=300 + (idx % 200),
                    ttft_ms=130,
                    elapsed_ms=4_000,
                    output_digest=blake2b256(f"out2-{idx}".encode()),
                    is_final=True,
                )
                meter.ingest_checkpoint(cp1)
                meter.ingest_checkpoint(cp2)
                res = meter.finalize_and_emit(
                    facility_id=blake2b256(f"inf-fac-{idx}".encode()),
                    tranche=1,
                    prompt_hash=blake2b256(f"prompt-{idx}".encode()),
                    eval_items=(EvalResultItem(f"q-{idx}", 10, True),),
                    min_eval_score_bps=9_000,
                    witness_keypairs=(wit_kp,),
                    predecessor_receipt=blake2b256(f"pred-{idx}".encode()),
                    buyer_keypair=buyer_kp,
                    now_ts=NOW + idx,
                )
                assert res.passed is True and res.unsigned_receipt_bytes <= MAX_UNSIGNED_RECEIPT_BYTES
                assert _decode_signed_receipt_envelope(res.envelope.encode()) == res.envelope
                seen.add(_vec_digest("oracle_inf_ok", idx, res.receipt.receipt_id()))
            else:
                cp_u = TokenCheckpointReceipt(
                    session_id=sess_id,
                    spec_hash=base_spec.spec_hash(),
                    provider_pubkey=prov_kp.pubkey,
                    seq=1 + (idx % 32),
                    n_in_tokens=64 + (idx % 512),
                    n_out_tokens=256 * (1 + (idx % 8)),
                    ttft_ms=80 + (idx % 50),
                    elapsed_ms=1_500 + idx,
                    output_digest=blake2b256(f"out-fast-{idx}".encode()),
                    is_final=(idx % 2 == 0),
                )
                assert len(cp_u.signing_digest()) == 32
                norm_map = _normalize_file_map({f"src/mod_{idx}.py": f"VAL = {idx}\n"})
                assert f"src/mod_{idx}.py" in norm_map
                charge = compute_inference_charge(cp_u.n_in_tokens, cp_u.n_out_tokens, 500, 1_500)
                assert charge >= 0
                seen.add(_vec_digest("oracle_cp_digest_ok", idx, cp_u.signing_digest()))
            valid_cnt += 1

        elif mode == 1:
            # Adversarial file-map paths (traversal, Windows ADS `:`, leading `/`/`\`, NUL, surrogates, empty)
            bad_path: Any = rng.choice(
                (
                    f"../secret_{idx}.py",
                    f"./../escape_{idx}.py",
                    f"a/b/../../c/../../escape_{idx}.py",
                    f"/etc/passwd_{idx}",
                    f"\\Windows\\System32\\{idx}",
                    f"C:\\temp\\{idx}.py",
                    f"subdir/file_{idx}.py:ntfs_stream",
                    f"test_{idx}.py\x00.txt",
                    f"test_\ud800_{idx}.py",
                    ".",
                    "././.",
                    idx,
                )
            )
            with pytest.raises(WorkOracleError):
                _normalize_rel_path(bad_path)
            seen.add(_vec_digest("oracle_bad_path", idx, repr(bad_path)))
            rej_cnt += 1

        elif mode == 2:
            # Anti-reward-hacking AST scanner: skips, vacuous tuples, trivial asserts, assertion deletion, harness tampering
            base = {f"tests/test_m{idx}.py": f"def test_fn():\n    assert calc({idx}) == {idx + 1}\n    assert calc(0) == 1\n"}
            sub = idx % 6
            if sub == 0:
                patch = {f"tests/test_m{idx}.py": f"import pytest\n@pytest.mark.skip\ndef test_fn():\n    assert calc({idx}) == {idx + 1}\n    assert calc(0) == 1\n"}
                exp_code = "SKIP_DECORATOR"
            elif sub == 1:
                patch = {f"tests/test_m{idx}.py": f"def test_fn():\n    assert (calc({idx}), {idx + 1})\n    assert calc(0) == 1\n"}
                exp_code = "VACUOUS_TUPLE_ASSERT"
            elif sub == 2:
                patch = {f"tests/test_m{idx}.py": f"def test_fn():\n    assert x_{idx} == x_{idx}\n    assert calc(0) == 1\n"}
                exp_code = "TRIVIAL_ASSERT"
            elif sub == 3:
                patch = {f"tests/./test_m{idx}.py": f"def test_fn():\n    assert calc({idx}) == {idx + 1}\n"}
                exp_code = "ASSERTION_DELETION"
            elif sub == 4:
                patch = {"conftest.py": f"# tamper {idx}\n"}
                exp_code = "HARNESS_TAMPERING"
            else:
                patch = {f"spec_{idx}.test.ts": f"it.skip('case {idx}', () => {{ expect(1).toBe(2); }});\n"}
                exp_code = "SKIP_JS_SKIP"
            findings = audit_test_integrity(patch, base)
            assert any(f.code == exp_code for f in findings), f"Missed {exp_code}: {findings}"
            seen.add(_vec_digest("oracle_ast_catch", idx, sub))
            rej_cnt += 1

        elif mode == 3:
            # Hostile Python source strings: NUL bytes, unpaired surrogates, syntax errors, deep AST expressions
            sub = idx % 4
            if sub == 0:
                src = f"x = {idx}\x00\n"
            elif sub == 1:
                src = f"x = '{chr(0xD800 + (idx % 2048))}'\n"
            elif sub == 2:
                src = f"def broken_{idx}(:\n    pass\n"
            else:
                depth = 220 + (idx % 80)
                src = "def test_deep():\n    assert " + ("(" * depth) + "x == 1" + (")" * depth) + "\n"
            findings = audit_test_integrity({f"tests/test_hostile_{idx}.py": src}, {})
            if sub < 3:
                assert any(f.code == "TEST_SYNTAX_ERROR" for f in findings)
            seen.add(_vec_digest("oracle_hostile_ast", idx, sub, len(src)))
            rej_cnt += 1

        elif mode == 4:
            # `InferenceSpec` & `WeightProvenanceAttestation` schema/type rejections
            sub = idx % 5
            with pytest.raises((WorkOracleError, CryptoError, ValueError)):
                if sub == 0:
                    InferenceSpec(f"bad.dot.{idx}", "fp8", b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, prov_kp.pubkey, 1, 1)
                elif sub == 1:
                    InferenceSpec(f"m{idx}", "fp8", "a" * 32, b"\x22" * 32, b"\x33" * 32, prov_kp.pubkey, 1, 1)  # type: ignore[arg-type]
                elif sub == 2:
                    InferenceSpec(f"m{idx}", "fp8", b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, prov_kp.pubkey, 1, 1, temperature=1 + idx)
                elif sub == 3:
                    InferenceSpec(f"m\ud800{idx}", "fp8", b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, prov_kp.pubkey, 1, 1)
                else:
                    WeightProvenanceAttestation(att_kp.pubkey, None, b"\x22" * 32, b"\x33" * 32, b"\x44" * 32)  # type: ignore[arg-type]
            seen.add(_vec_digest("oracle_inf_spec_bad", idx, sub))
            rej_cnt += 1

        elif mode == 5:
            # `TokenCheckpointReceipt` & `InferenceMeter.ingest_checkpoint` stride, context-window, bool & sig violations
            sess_id = blake2b256(f"bad-sess-{idx}".encode())
            meter = InferenceMeter(base_spec_fast, sess_id)
            sub = idx % 5
            with pytest.raises((WorkOracleError, ValueError)):
                if sub == 0:
                    # Non-final checkpoint not advancing by exact 256-token stride (with forged/bad sig or live sig)
                    cp = (
                        meter.create_signed_checkpoint(prov_kp, seq=1, n_in_tokens=10, n_out_tokens=1 + (idx % 255), ttft_ms=50, elapsed_ms=100, output_digest=b"\x55" * 32, is_final=False)
                        if (idx == 6 or idx % 1024 == 6)
                        else TokenCheckpointReceipt(sess_id, meter.spec_hash, prov_kp.pubkey, 1, 10, 1 + (idx % 255), 50, 100, b"\x55" * 32, is_final=False, provider_signature=b"\x00" * 65)
                    )
                    meter.ingest_checkpoint(cp)
                elif sub == 1:
                    # Context window exceeded (> 8192)
                    cp = (
                        meter.create_signed_checkpoint(prov_kp, seq=1, n_in_tokens=8100, n_out_tokens=100 + (idx % 100), ttft_ms=50, elapsed_ms=100, output_digest=b"\x55" * 32, is_final=True)
                        if (idx == 14 or idx % 1024 == 14)
                        else TokenCheckpointReceipt(sess_id, meter.spec_hash, prov_kp.pubkey, 1, 8100, 100 + (idx % 100), 50, 100, b"\x55" * 32, is_final=True, provider_signature=b"\x00" * 65)
                    )
                    meter.ingest_checkpoint(cp)
                elif sub == 2:
                    # Wrong seq number
                    cp = TokenCheckpointReceipt(sess_id, meter.spec_hash, prov_kp.pubkey, 2 + (idx % 10), 10, 100, 50, 100, b"\x55" * 32, is_final=True, provider_signature=b"\x00" * 65)
                    meter.ingest_checkpoint(cp)
                elif sub == 3:
                    # Non-bool `is_final` ("false")
                    TokenCheckpointReceipt(sess_id, meter.spec_hash, prov_kp.pubkey, 1, 10, 100, 50, 100, b"\x55" * 32, is_final="false")  # type: ignore[arg-type]
                else:
                    # Tampered signature
                    bad_cp = TokenCheckpointReceipt(sess_id, meter.spec_hash, prov_kp.pubkey, 1, 10, 100, 50, 100, b"\x55" * 32, is_final=True, provider_signature=b"\x00" * 65)
                    meter.ingest_checkpoint(bad_cp)
            seen.add(_vec_digest("oracle_cp_bad", idx, sub))
            rej_cnt += 1

        elif mode == 6:
            # `compute_inference_charge`, `compute_eval_score_bps`, `compute_p95_int` exact integer bounds
            sub = idx % 3
            with pytest.raises((WorkOracleError, ValueError)):
                if sub == 0:
                    compute_inference_charge(True, 100, 100, 100)  # type: ignore[arg-type]
                elif sub == 1:
                    compute_eval_score_bps([(10 + idx, 1)])  # type: ignore[list-item]
                else:
                    compute_p95_int([])
            seen.add(_vec_digest("oracle_math_bad", idx, sub))
            rej_cnt += 1

        else:
            # `classify_failure` deterministic classification property checks
            assert classify_failure(1, f"ImportError: No module named m{idx}", "") == FailBeforeKind.IMPORT_OR_SYNTAX_ERROR
            assert classify_failure(1, f"E   assert {idx} == {idx + 1}", "") == FailBeforeKind.ASSERTION_FAILURE
            assert classify_failure(-1, "", "", timed_out=True) == FailBeforeKind.TIMEOUT
            seen.add(_vec_digest("oracle_classify", idx))
            valid_cnt += 1

    _record_target(
        "work_oracle_path_ast_and_inference_receipt",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 10: Celaut #265 (`basis_credit_v1`) & #711 (`ergo_prepaid_v1`) (`valun_core/celaut_adapters.py`)
# ===========================================================================


def test_target10_celaut_265_711_instrument_and_claim_codec_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(10)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    kp_issuer, kp_creditor = _SHARED_KPS[0], _SHARED_KPS[1]
    schedule = MuMeterSchedule(price_num=7, price_den=3)

    # Regression T1-CELAUT-01: non-bytes `asset_id`/`token_id`, bool `current_height`/`claim_height`, corrupt `MeterSnapshot`
    t_ref = TypedRef33(RefKind.TRACKER, b"\x11" * 32)
    c_ref = TypedRef33(RefKind.CHANNEL, b"\x11" * 32)
    with pytest.raises(CelautAdapterError):
        BasisCreditNote("ergo", t_ref, kp_issuer.pubkey, kp_creditor.pubkey, None, 0, 0, 0, 0)  # type: ignore[arg-type]
    with pytest.raises(CelautAdapterError):
        BasisCreditNote("ergo", t_ref, kp_issuer.pubkey, kp_creditor.pubkey, b"\x22" * 32, 0, 0, 0, 0, token_id="a" * 32)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        MeterSnapshot(session_epoch=-1, cumulative_mu=0, cumulative_charge=0)
    seen.add(_vec_digest("celaut_regressions"))
    rej_cnt += 3

    # Pre-sign reusable canonical fixtures so structural/window/cross-adapter/bool fuzzing avoids 25,000 duplicate EC scalar multiplications
    pre_raw32 = blake2b256(b"celaut-pre-shared")
    pre_basis_ad = BasisCreditAdapter(
        network_id="ergo",
        tracker_ref=TypedRef33(RefKind.TRACKER, pre_raw32),
        issuer_pubkey=kp_issuer.pubkey,
        creditor_pubkey=kp_creditor.pubkey,
        asset_id=b"\x00" * 32,
        credit_limit=500_000,
        schedule=schedule,
    )
    pre_chan_ad = ErgoPrepaidChannelAdapter(
        network_id="ergo",
        channel_ref=TypedRef33(RefKind.CHANNEL, pre_raw32),
        payer_pubkey=kp_issuer.pubkey,
        payee_pubkey=kp_creditor.pubkey,
        asset_id=b"\x00" * 32,
        capacity=10_000,
        opening_height=100,
        expiry_height=200,
        schedule=schedule,
    )
    pre_note_20 = pre_basis_ad.create_signed_note(kp_issuer, cumulative_mu=20, timestamp_ms=10)
    pre_note_10 = pre_basis_ad.create_signed_note(kp_issuer, cumulative_mu=10, timestamp_ms=20)
    pre_note_200 = pre_basis_ad.create_signed_note(kp_issuer, cumulative_mu=200, timestamp_ms=30)
    pre_voucher_15 = pre_chan_ad.create_signed_voucher(kp_issuer, cumulative_mu=15)
    pre_claim_205 = pre_chan_ad.create_redemption_claim(kp_creditor, pre_voucher_15, claim_height=205)

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode == 0:
            # Valid #265 BasisCreditAdapter & #711 ErgoPrepaidChannelAdapter + V03C redemption conservation
            raw_id = blake2b256(f"celaut-{idx}".encode())
            mu = 3 + (idx % 500)
            if idx == 8 or idx % 1024 == 0:
                basis_ad = BasisCreditAdapter(
                    network_id="ergo-mainnet",
                    tracker_ref=TypedRef33(RefKind.TRACKER, raw_id),
                    issuer_pubkey=kp_issuer.pubkey,
                    creditor_pubkey=kp_creditor.pubkey,
                    asset_id=b"\x00" * 32,
                    credit_limit=1_000_000,
                    schedule=schedule,
                )
                note = basis_ad.create_signed_note(kp_issuer, cumulative_mu=mu, timestamp_ms=1_000 + idx)
                delta = basis_ad.accept_instrument(note)
                assert delta == schedule.charge(mu) and note.verify_signature() is True

                chan_ad = ErgoPrepaidChannelAdapter(
                    network_id="ergo-mainnet",
                    channel_ref=TypedRef33(RefKind.CHANNEL, raw_id),
                    payer_pubkey=kp_issuer.pubkey,
                    payee_pubkey=kp_creditor.pubkey,
                    asset_id=b"\x00" * 32,
                    capacity=1_000_000,
                    opening_height=100,
                    expiry_height=500,
                    schedule=schedule,
                )
                voucher = chan_ad.create_signed_voucher(kp_issuer, cumulative_mu=mu)
                claim = chan_ad.create_redemption_claim(kp_creditor, voucher, claim_height=200)
                payout, change = chan_ad.redeem_channel(claim, current_height=200)
                assert payout + change == 1_000_000 and payout == schedule.charge(mu)
            else:
                chg = schedule.charge(mu)
                note_u = BasisCreditNote(
                    "ergo-mainnet",
                    TypedRef33(RefKind.TRACKER, raw_id),
                    kp_issuer.pubkey,
                    kp_creditor.pubkey,
                    b"\x00" * 32,
                    idx,
                    mu,
                    chg,
                    1_000 + idx,
                )
                voucher_u = PrepaidChannelVoucher(
                    "ergo-mainnet",
                    TypedRef33(RefKind.CHANNEL, raw_id),
                    kp_issuer.pubkey,
                    kp_creditor.pubkey,
                    b"\x00" * 32,
                    idx,
                    mu,
                    chg,
                    500,
                )
                assert note_u.signing_digest() != voucher_u.signing_digest()
            seen.add(_vec_digest("celaut_ok", idx, raw_id))
            valid_cnt += 1

        elif mode == 1:
            # Cross-adapter EIP-4 `tracker_nft_id == opening_box_id` confusion strictly rejected in BOTH directions!
            same_raw32 = blake2b256(f"eip4-alias-{idx}".encode())
            basis_ad = BasisCreditAdapter(
                network_id="ergo",
                tracker_ref=TypedRef33(RefKind.TRACKER, same_raw32),
                issuer_pubkey=kp_issuer.pubkey,
                creditor_pubkey=kp_creditor.pubkey,
                asset_id=b"\x00" * 32,
                credit_limit=500_000,
                schedule=schedule,
            )
            chan_ad = ErgoPrepaidChannelAdapter(
                network_id="ergo",
                channel_ref=TypedRef33(RefKind.CHANNEL, same_raw32),
                payer_pubkey=kp_issuer.pubkey,
                payee_pubkey=kp_creditor.pubkey,
                asset_id=b"\x00" * 32,
                capacity=500_000,
                opening_height=10,
                expiry_height=200,
                schedule=schedule,
            )
            with pytest.raises(CelautAdapterError):
                basis_ad.verify_instrument(pre_voucher_15)
            with pytest.raises(CelautAdapterError):
                chan_ad.verify_instrument(pre_note_20, current_height=50 + (idx % 100))
            seen.add(_vec_digest("celaut_cross_reject", idx, same_raw32))
            rej_cnt += 1

        elif mode == 2:
            # Python `bool`-as-`int` on `current_height`, `claim_height`, `cumulative_mu`, `session_epoch`, `price_num`
            sub = idx % 4
            with pytest.raises(ValueError):
                if sub == 0:
                    pre_chan_ad.verify_instrument(pre_voucher_15, current_height=True)  # type: ignore[arg-type]
                elif sub == 1:
                    ChannelRedemptionClaim(voucher=pre_voucher_15, claim_height=True)  # type: ignore[arg-type]
                elif sub == 2:
                    MuMeterSchedule(price_num=True, price_den=1 + idx)  # type: ignore[arg-type]
                else:
                    pre_chan_ad.refund_expired_channel(current_height=True, payer_refund_signature=b"\x00" * 65)  # type: ignore[arg-type]
            seen.add(_vec_digest("celaut_bool_trap", idx, sub))
            rej_cnt += 1

        elif mode == 3:
            # Non-bytes / wrong-RefKind / lone-surrogate / self-pubkey construction failures
            sub = idx % 5
            with pytest.raises((CelautAdapterError, CryptoError, ValueError)):
                if sub == 0:
                    BasisCreditNote(f"net\ud800{idx}", t_ref, kp_issuer.pubkey, kp_creditor.pubkey, b"\x00" * 32, 0, 0, 0, 0)
                elif sub == 1:
                    BasisCreditNote("ergo", c_ref, kp_issuer.pubkey, kp_creditor.pubkey, b"\x00" * 32, 0, 0, 0, 0)
                elif sub == 2:
                    PrepaidChannelVoucher("ergo", t_ref, kp_issuer.pubkey, kp_creditor.pubkey, b"\x00" * 32, 0, 10, 23, 100)
                elif sub == 3:
                    PrepaidChannelVoucher("ergo", c_ref, kp_issuer.pubkey, kp_creditor.pubkey, "a" * 32, 0, 10, 23, 100)  # type: ignore[arg-type]
                else:
                    BasisCreditNote("ergo", t_ref, kp_issuer.pubkey, kp_issuer.pubkey, b"\x00" * 32, 0, 0, 0, 0)
            seen.add(_vec_digest("celaut_type_bad", idx, sub))
            rej_cnt += 1

        elif mode == 4:
            # Metering formula mismatch (`cumulative_debt != charge(mu)`), credit_limit breach, decreasing MU
            basis_ad = BasisCreditAdapter(
                network_id="ergo",
                tracker_ref=TypedRef33(RefKind.TRACKER, pre_raw32),
                issuer_pubkey=kp_issuer.pubkey,
                creditor_pubkey=kp_creditor.pubkey,
                asset_id=b"\x00" * 32,
                credit_limit=100,
                schedule=schedule,
            )
            if idx == 5 or idx % 256 == 5:
                basis_ad.accept_instrument(pre_note_20)
            else:
                basis_ad.restore_snapshot(MeterSnapshot(session_epoch=0, cumulative_mu=20, cumulative_charge=schedule.charge(20)))
            sub = idx % 3
            with pytest.raises(CelautAdapterError):
                if sub == 0:
                    # Decreasing MU
                    basis_ad.verify_instrument(pre_note_10)
                elif sub == 1:
                    # Exceeds credit_limit=100
                    basis_ad.verify_instrument(pre_note_200)
                else:
                    # Corrupted snapshot charge != charge(mu)
                    basis_ad.restore_snapshot(MeterSnapshot(session_epoch=0, cumulative_mu=30, cumulative_charge=999 + idx))
            seen.add(_vec_digest("celaut_meter_bad", idx, sub))
            rej_cnt += 1

        elif mode == 5:
            # V03C expiry window & double-close / missing-payee-sig stale-voucher griefing checks
            chan_ad = ErgoPrepaidChannelAdapter(
                network_id="ergo",
                channel_ref=TypedRef33(RefKind.CHANNEL, pre_raw32),
                payer_pubkey=kp_issuer.pubkey,
                payee_pubkey=kp_creditor.pubkey,
                asset_id=b"\x00" * 32,
                capacity=10_000,
                opening_height=100,
                expiry_height=200,
                schedule=schedule,
            )
            sub = idx % 4
            with pytest.raises(CelautAdapterError):
                if sub == 0:
                    # Redemption at/after expiry_height forbidden
                    chan_ad.redeem_channel(pre_claim_205, current_height=205 + (idx % 50))
                elif sub == 1:
                    # Missing payee signature (third-party griefing attempt)
                    chan_ad.redeem_channel(ChannelRedemptionClaim(voucher=pre_voucher_15, claim_height=150, payee_signature=b""), current_height=150)
                elif sub == 2:
                    # Refund before expiry_height forbidden
                    chan_ad.refund_expired_channel(current_height=199 - (idx % 90), payer_refund_signature=b"\x00" * 65)
                else:
                    # Channel lifetime > MAX_CHANNEL_LIFETIME_BLOCKS (64,800)
                    ErgoPrepaidChannelAdapter(
                        network_id="ergo",
                        channel_ref=c_ref,
                        payer_pubkey=kp_issuer.pubkey,
                        payee_pubkey=kp_creditor.pubkey,
                        asset_id=b"\x00" * 32,
                        capacity=1000,
                        opening_height=10,
                        expiry_height=10 + 64_801 + idx,
                        schedule=schedule,
                    )
            seen.add(_vec_digest("celaut_window_bad", idx, sub))
            rej_cnt += 1

        elif mode == 6:
            # Post-expiry valid payer refund conservation & schedule monotonicity
            raw_id = blake2b256(f"refund-{idx}".encode())
            if idx == 7 or idx % 256 == 7:
                chan_ad = ErgoPrepaidChannelAdapter(
                    network_id="ergo",
                    channel_ref=TypedRef33(RefKind.CHANNEL, raw_id),
                    payer_pubkey=kp_issuer.pubkey,
                    payee_pubkey=kp_creditor.pubkey,
                    asset_id=b"\x00" * 32,
                    capacity=5_000 + idx,
                    opening_height=10,
                    expiry_height=100,
                    schedule=schedule,
                )
                h_now = 100 + (idx % 100)
                ref_digest = domain_hash_cbor("valun/celaut/ergo-prepaid-refund/v1", ["ergo", chan_ad.channel_ref.to_bytes(), 100, h_now])
                refunded = chan_ad.refund_expired_channel(current_height=h_now, payer_refund_signature=kp_issuer.sign(ref_digest))
                assert refunded == 5_000 + idx and chan_ad.closed is True
            else:
                sched = MuMeterSchedule(price_num=1 + (idx % 97), price_den=1 + (idx % 19))
                assert sched.charge(idx + 1) >= sched.charge(idx)
            seen.add(_vec_digest("celaut_refund_ok", idx, raw_id))
            valid_cnt += 1

        else:
            # Forged payer / upstream-basis signature rejection
            if idx == 8 or idx % 1024 == 8:
                bad_iss_sig = pre_note_20.issuer_signature
                bad_up_sig: bytes | None = b"\x81" + rng.randbytes(64)
            else:
                bad_iss_sig = b"\x81" + rng.randbytes(64)
                bad_up_sig = pre_note_20.upstream_basis_signature
            forged = BasisCreditNote(
                network_id=pre_note_20.network_id,
                tracker_ref=pre_note_20.tracker_ref,
                issuer_pubkey=pre_note_20.issuer_pubkey,
                creditor_pubkey=pre_note_20.creditor_pubkey,
                asset_id=pre_note_20.asset_id,
                session_epoch=pre_note_20.session_epoch,
                cumulative_mu=pre_note_20.cumulative_mu,
                cumulative_debt=pre_note_20.cumulative_debt,
                timestamp_ms=pre_note_20.timestamp_ms,
                issuer_signature=bad_iss_sig,
                upstream_basis_signature=bad_up_sig,
            )
            with pytest.raises(CelautAdapterError):
                pre_basis_ad.verify_instrument(forged)
            seen.add(_vec_digest("celaut_forged_upstream", idx, bad_iss_sig))
            rej_cnt += 1

    _record_target(
        "celaut_265_711_instrument_and_claim_codec",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 11: CLI AVL+ JSON Verifier & Observatory HTML/Accept Parsers (`cli.py` & `_observatory.py`)
# ===========================================================================


class _MockHeaders:
    def __init__(self, values: Any) -> None:
        self._values = values

    def get_all(self, name: str, default: Any = None) -> Any:
        return self._values if name == "Accept" else default


def test_target11_cli_avl_json_and_observatory_html_parsers_fuzz(tmp_path: Path) -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(11)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    kp = _SHARED_KPS[0]
    card = PeerCard("obs-peer", kp.pubkey, "http://127.0.0.1:9100", ("BILL", "CLEAR"), 1_700_000_000).sign(kp)

    # Prebuild a valid 3-key Scorex AVL+ tree + inclusion proof fixture
    tree = ScorexAvlTree()
    k1 = blake2b256(b"avl-k1")
    k2 = blake2b256(b"avl-k2")
    k3 = blake2b256(b"avl-k3")
    tree.insert_or_update(k1, b"\x00" * 7 + b"\x0a")
    tree.insert_or_update(k2, b"\x00" * 7 + b"\x14")
    tree.insert_or_update(k3, b"\x00" * 7 + b"\x1e")
    root_hex = tree.digest_hex()
    inc_proof = tree.lookup_with_proof(k2)
    valid_proof_dict = {
        "query_key": inc_proof.query_key.hex(),
        "found": inc_proof.found,
        "leaf_key": inc_proof.leaf_key.hex(),
        "leaf_value": inc_proof.leaf_value.hex(),
        "leaf_next_key": inc_proof.leaf_next_key.hex(),
        "path": [[side, bal, sib.hex()] for side, bal, sib in inc_proof.path],
        "tree_height": inc_proof.tree_height,
    }

    probe_file = tmp_path / "avl_probe.json"

    # Regressions T1-CLI-01 & T1-OBS-01:
    probe_file.write_text("[1, 2, 3]", encoding="utf-8")
    r_list = verify_avl_file(probe_file)
    assert r_list["ok"] is False
    probe_file.write_text(json.dumps({"expected_digest33": "  " + ("aa" * 32), "entries": []}), encoding="utf-8")
    r_ws = verify_avl_file(probe_file)
    assert r_ws["ok"] is False and "expected_digest33" in r_ws["errors"][0]

    for page_fn in (observatory, bank_console, privacy_lab):
        rendered = page_fn({"ok": True, "mainnet": None, "smart_contracts": None, "economic_engine": None, "circuit_breaker": None, "network_honesty": None, "balance_sheet_nanoerg": None}, card)
        assert isinstance(rendered, bytes) and b"<!doctype html>" in rendered.lower()
    seen.add(_vec_digest("cli_obs_regressions"))
    valid_cnt += 3
    rej_cnt += 2

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 7
        idx += 1

        if mode == 0:
            # Valid `verify_avl_file` proof verification
            doc = {
                "expected_digest33": root_hex if idx % 2 == 0 else root_hex.upper(),
                "proof": valid_proof_dict,
            }
            if idx % 5 == 0:
                doc["entries"] = [[k1.hex(), (b"\x00" * 7 + b"\x0a").hex()], [k2.hex(), (b"\x00" * 7 + b"\x14").hex()], [k3.hex(), (b"\x00" * 7 + b"\x1e").hex()]]
            probe_file.write_text(json.dumps(doc), encoding="utf-8")
            res = verify_avl_file(probe_file)
            assert res["ok"] is True and res["proof_verified"] is True
            seen.add(_vec_digest("cli_avl_ok", idx, idx % 5))
            valid_cnt += 1

        elif mode == 1:
            # Malformed JSON roots, invalid UTF-8 bytes, truncated JSON, directory path in `verify_avl_file`
            sub = idx % 5
            if sub == 0:
                res = verify_avl_file(tmp_path)  # directory, not a file!
            else:
                if sub == 1:
                    probe_file.write_bytes(INVALID_UTF8_BYTES[idx % len(INVALID_UTF8_BYTES)] + str(idx).encode())
                elif sub == 2:
                    probe_file.write_text(json.dumps([idx, "not-an-object"]), encoding="utf-8")
                elif sub == 3:
                    probe_file.write_text(f'{{"expected_digest33": "{root_hex[:60]}', encoding="utf-8")
                else:
                    probe_file.write_text((('{"a":' * 1100) + "1" + ("}" * 1100)) if idx == 5 else json.dumps(idx), encoding="utf-8")
                res = verify_avl_file(probe_file)
            assert res["ok"] is False and res["errors"]
            seen.add(_vec_digest("cli_avl_raw_bad", idx, sub))
            rej_cnt += 1

        elif mode == 2:
            # Malformed `expected_digest33`, whitespace hex, string `"false"`, bool `tree_height`, bad Merkle path
            sub = idx % 6
            p_mut = dict(valid_proof_dict)
            exp_d: Any = root_hex
            if sub == 0:
                exp_d = "  " + root_hex[:64]
            elif sub == 1:
                p_mut["found"] = "false"  # must NOT coerce truthy string `"false"` to `True`!
            elif sub == 2:
                p_mut["tree_height"] = True
            elif sub == 3:
                p_mut["query_key"] = "  " + k2.hex()[:62]
            elif sub == 4:
                p_mut["path"] = [["L", True, "aa" * 32]]
            else:
                p_mut["leaf_value"] = f"zz{idx:04x}"
            probe_file.write_text(json.dumps({"expected_digest33": exp_d, "proof": p_mut}), encoding="utf-8")
            res = verify_avl_file(probe_file)
            assert res["ok"] is False and res["errors"]
            seen.add(_vec_digest("cli_avl_schema_bad", idx, sub))
            rej_cnt += 1

        elif mode == 3:
            # `prefers_html` HTTP `Accept` header parser fuzzing
            sub = idx % 5
            if sub == 0:
                hdr = _MockHeaders([f"text/html;q=0.9, application/json;q=0.{idx % 8}"])
                assert prefers_html(hdr) is True
                seen.add(_vec_digest("accept_html_true", idx))
                valid_cnt += 1
            else:
                bad_hdr = rng.choice(
                    (
                        _MockHeaders([f"application/json;q=1.0, text/html;q=0.{idx % 9}"]),
                        _MockHeaders([f"text/html;q=1.000{1 + (idx % 9)}"]),  # >3 decimals rejected
                        _MockHeaders([f"text/html;q=0.5;q=0.{idx % 9}"]),     # duplicate q rejected
                        _MockHeaders([f"text/html;foo=bar_{idx}"]),           # unknown param rejected
                        _MockHeaders([idx]),                                  # non-str header value
                        _MockHeaders(idx),                                    # non-list get_all return
                        None,
                    )
                )
                assert prefers_html(bad_hdr) is False
                seen.add(_vec_digest("accept_html_false", idx, sub))
                rej_cnt += 1

        elif mode == 4:
            # `observatory` HTML XSS escaping & degraded/null/bool status fuzzing
            xss = f'</script><svg onload=alert({idx})>"{HOSTILE_STRINGS[idx % len(HOSTILE_STRINGS)]}'
            st_obj: Any = {
                "ok": rng.choice((True, False, None, "true")),
                "peer_id": xss,
                "avl_digest_hex": xss,
                "version": xss,
                "unique_external_senders": rng.choice((idx, True, -1, 1 << 80, xss)),
                "inbound_envelopes": rng.choice((idx, False, None)),
                "smart_contracts": rng.choice((None, [], "bad", {xss: True, "v17_adversarial_rejections": idx})),
            }
            out_html = observatory(st_obj, card).decode("utf-8")
            assert f"<svg onload=alert({idx})>" not in out_html
            assert out_html.count("<script>") == 1
            seen.add(_vec_digest("obs_fuzz", idx, xss))
            valid_cnt += 1

        elif mode == 5:
            # `bank_console` degraded/hostile snapshot fuzzing (zero AttributeError/TypeError, zero unescaped XSS)
            xss = f'<img src=x onerror=alert({idx})>'
            bstat: Any = {
                "balance_sheet_nanoerg": rng.choice((None, {"reserve_equity": rng.choice((idx * 10**9, True, xss))})),
                "circuit_breaker": rng.choice((None, {"state": xss})),
                "economic_engine": rng.choice((None, {"revenue_breakdown_nanoerg": None, "total_quotes_signed": xss})),
                "smart_contracts": rng.choice((None, {"v12_autonomous_bank_vault": rng.choice((None, {"p2s_address": xss}))})),
                "network_honesty": rng.choice((None, {"mainnet_rpc_live": True, "mainnet_height": rng.choice((idx, True, -5))})),
                "mainnet": rng.choice(
                    (
                        None,
                        {
                            "mainnet_rpc_live": True,
                            "consensus": rng.choice((None, {"invariants_clean": False})),
                            "contracts": None,
                            "live_v17_dark_banks": [None, "bad", {"valid_v17_dark_bank": True, "value_nanoerg": idx + 1, "tx_id": xss, "vault_nft_id": xss}],
                            "vault_migration_lineage": [None, {"tx_id": "a" * 64, "label": xss, "height": True}],
                        },
                    )
                ),
            }
            out_html = bank_console(bstat, card).decode("utf-8")
            assert xss not in out_html
            assert html.escape(xss) in out_html or "<!doctype html>" in out_html.lower()
            seen.add(_vec_digest("bank_console_fuzz", idx))
            valid_cnt += 1

        else:
            # `privacy_lab` degraded/hostile snapshot fuzzing
            xss = f'</script><b onmouseover=alert({idx})>'
            bstat = {
                "smart_contracts": rng.choice((None, {"v15_nums_pedersen_h_hex": xss, "v15_zk_dark_pool_bill": None})),
                "mainnet": rng.choice((None, {"mainnet_rpc_live": True, "live_v15_dark_bills": [{"valid_v15_bill": True, "value_nanoerg": True}]})),
                "network_honesty": None,
            }
            out_html = privacy_lab(bstat, card).decode("utf-8")
            assert xss not in out_html
            seen.add(_vec_digest("privacy_lab_fuzz", idx))
            valid_cnt += 1

    _record_target(
        "cli_avl_json_and_observatory_html_parsers",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )


# ===========================================================================
# TARGET 12: DishonorReceipt, NovationConsent & KMS AES-GCM Snapshot Codec (`clearing.py` & `kms_seal.py`)
# ===========================================================================


def test_target12_clearing_dishonor_receipt_and_kms_seal_codec_fuzz() -> None:
    t0 = time.perf_counter()
    seed, rng = _target_rng(12)
    seen: set[bytes] = set()
    valid_cnt = 0
    rej_cnt = 0

    kp_issuer, kp_reporter = _SHARED_KPS[0], _SHARED_KPS[1]
    dek = seal.derive_state_dek(b"\x77" * 32)
    aad = b"valun-enclave-sqlite/1:https://enclave.valun.tech"
    try:
        from cryptography.exceptions import InvalidTag as _InvalidTag  # type: ignore[import-not-found]

        has_crypto = True
        tag_exc: tuple[type[BaseException], ...] = (ValueError, _InvalidTag)
    except ImportError:
        has_crypto = False
        tag_exc = (ValueError,)

    idx = 0
    while (valid_cnt + rej_cnt) < TARGET_VECTORS:
        mode = idx % 8
        idx += 1

        if mode == 0:
            # Valid hash-chained DishonorLog append & conservation `principal == settled + recovered + outstanding`
            inv_id = blake2b256(f"inv-{idx}".encode())
            dom_id = blake2b256(b"dom")
            ep_id = blake2b256(f"ep-{idx}".encode())
            r0_u = DishonorReceipt(
                previous_receipt_id=None,
                domain_id=dom_id,
                epoch_id=ep_id,
                issuer=kp_issuer.pubkey,
                reporting_creditor=kp_reporter.pubkey,
                invoice_id=inv_id,
                obligation_root=b"\x11" * 32,
                asset_id=b"\x00" * 32,
                principal_atoms=1_000 + idx,
                settled_atoms=200,
                recovered_atoms=300,
                outstanding_atoms=500 + idx,
                deadline_ms=1_000,
                observation_time_ms=1_100,
                classification=DishonorClassification.MISSED_CUTOFF,
                reason_code=DishonorReasonCode.NO_SETTLEMENT_EVIDENCE,
                evidence_root=b"\x22" * 32,
            )
            if idx == 8 or idx % 256 == 0:
                log = DishonorLog()
                r0 = DishonorReceipt(**{**r0_u.__dict__, "reporter_signature": kp_reporter.sign(r0_u.signing_digest())})
                rid0 = log.append(r0)
                r1_u = DishonorReceipt(
                    **{
                        **r0_u.__dict__,
                        "previous_receipt_id": rid0,
                        "classification": DishonorClassification.CONFIRMED_DISHONOR,
                        "reporter_signature": b"",
                    }
                )
                r1 = DishonorReceipt(**{**r1_u.__dict__, "reporter_signature": kp_reporter.sign(r1_u.signing_digest())})
                rid1 = log.append(r1)
                assert len(log.history_for_invoice(inv_id)) == 2 and rid0 != rid1
                seen.add(_vec_digest("dishonor_ok", idx, rid1))
            else:
                d0 = r0_u.signing_digest()
                rid0 = r0_u.receipt_id()
                r1_u = DishonorReceipt(
                    **{
                        **r0_u.__dict__,
                        "previous_receipt_id": rid0,
                        "classification": DishonorClassification.CONFIRMED_DISHONOR,
                    }
                )
                assert len(d0) == 32 and rid0 == d0 and r1_u.receipt_id() != rid0
                seen.add(_vec_digest("dishonor_digest_ok", idx, rid0, r1_u.receipt_id()))
            valid_cnt += 1

        elif mode == 1:
            # DishonorReceipt conservation violations (`principal != settled + recovered + outstanding`), bools, bad roots
            sub = idx % 4
            with pytest.raises((ClearingError, CryptoError, ValueError)):
                if sub == 0:
                    DishonorReceipt(
                        None, b"\x11" * 32, b"\x22" * 32, kp_issuer.pubkey, kp_reporter.pubkey,
                        b"\x33" * 32, b"\x44" * 32, b"\x00" * 32,
                        principal_atoms=1_000 + idx, settled_atoms=500, recovered_atoms=500, outstanding_atoms=1,
                        deadline_ms=10, observation_time_ms=20,
                        classification=DishonorClassification.MISSED_CUTOFF,
                        reason_code=DishonorReasonCode.NO_SETTLEMENT_EVIDENCE,
                        evidence_root=b"\x55" * 32,
                    )
                elif sub == 1:
                    DishonorReceipt(
                        None, b"\x11" * 32, b"\x22" * 32, kp_issuer.pubkey, kp_reporter.pubkey,
                        b"\x33" * 32, b"\x44" * 32, b"\x00" * 32,
                        principal_atoms=True, settled_atoms=0, recovered_atoms=0, outstanding_atoms=1,  # type: ignore[arg-type]
                        deadline_ms=10, observation_time_ms=20,
                        classification=DishonorClassification.MISSED_CUTOFF,
                        reason_code=DishonorReasonCode.NO_SETTLEMENT_EVIDENCE,
                        evidence_root=b"\x55" * 32,
                    )
                elif sub == 2:
                    DishonorReceipt(
                        b"\x99" * 31, b"\x11" * 32, b"\x22" * 32, kp_issuer.pubkey, kp_reporter.pubkey,
                        b"\x33" * 32, b"\x44" * 32, b"\x00" * 32,
                        principal_atoms=100 + idx, settled_atoms=0, recovered_atoms=0, outstanding_atoms=100 + idx,
                        deadline_ms=10, observation_time_ms=20,
                        classification=DishonorClassification.MISSED_CUTOFF,
                        reason_code=DishonorReasonCode.NO_SETTLEMENT_EVIDENCE,
                        evidence_root=b"\x55" * 32,
                    )
                else:
                    # Initial receipt with non-None previous_receipt_id or invalid sig rejected by DishonorLog
                    log = DishonorLog()
                    ru = DishonorReceipt(
                        blake2b256(f"orphan-{idx}".encode()), b"\x11" * 32, b"\x22" * 32,
                        kp_issuer.pubkey, kp_reporter.pubkey, blake2b256(f"inv2-{idx}".encode()),
                        b"\x44" * 32, b"\x00" * 32, 100, 0, 0, 100, 10, 20,
                        DishonorClassification.MISSED_CUTOFF, DishonorReasonCode.NO_SETTLEMENT_EVIDENCE, b"\x55" * 32,
                    )
                    rs = (
                        DishonorReceipt(**{**ru.__dict__, "reporter_signature": kp_reporter.sign(ru.signing_digest())})
                        if (idx <= 32 or idx % 32 == 3)
                        else DishonorReceipt(**{**ru.__dict__, "reporter_signature": b"\x80" + (b"\x01" * 64)})
                    )
                    log.append(rs)
            seen.add(_vec_digest("dishonor_bad", idx, sub))
            rej_cnt += 1

        elif mode == 2:
            # NovationConsent construction & expiry / signature verification
            sub = idx % 3
            if sub == 0:
                nc_u = NovationConsent(
                    proposal_id=blake2b256(f"prop-{idx}".encode()),
                    signer=kp_issuer.pubkey,
                    authorized_input_slices=(blake2b256(f"s-{idx}".encode()),),
                    accepted_replacement_root=b"\xaa" * 32,
                    accepted_collateral_root=b"\xbb" * 32,
                    expiry_ms=5_000,
                )
                if idx <= 24 or idx % 64 == 2:
                    nc = NovationConsent(**{**nc_u.__dict__, "signature": kp_issuer.sign(nc_u.signing_digest())})
                    assert nc.verify(now_ms=5_000) is True
                else:
                    nc = nc_u
                    assert len(nc.signing_digest()) == 32
                assert nc.verify(now_ms=5_001 + idx) is False
                seen.add(_vec_digest("novation_ok_exp", idx, nc_u.signing_digest()))
                valid_cnt += 1
            elif sub == 1:
                with pytest.raises((ClearingError, ValueError)):
                    NovationConsent(b"\x11" * 31, kp_issuer.pubkey, (), b"\xaa" * 32, b"\xbb" * 32, idx)
                seen.add(_vec_digest("novation_bad_len", idx))
                rej_cnt += 1
            else:
                with pytest.raises((ClearingError, ValueError)):
                    NovationConsent(b"\x11" * 32, kp_issuer.pubkey, (), b"\xaa" * 32, b"\xbb" * 32, True)  # type: ignore[arg-type]
                seen.add(_vec_digest("novation_bool_exp", idx))
                rej_cnt += 1

        elif mode == 3:
            # `kms_seal` HKDF-SHA256 RFC 5869 domain separation & AES-256-GCM snapshot bijection (when cryptography present)
            if has_crypto:
                pt = rng.randbytes(rng.randint(0, 128)) + f"-{idx}".encode()
                blob = seal.seal_bytes_aesgcm(pt, dek, aad=aad)
                assert blob.startswith(seal.MAGIC)
                assert seal.unseal_bytes_aesgcm(blob, dek, aad=aad) == pt
                seen.add(_vec_digest("seal_ok", idx, blob))
            else:
                seed_a = blake2b256(f"hkdf-seed-{idx}".encode())
                ctx_a = f"valun-enclave-sqlite-dek/1:{idx}".encode()
                ctx_b = f"valun-enclave-sqlite-dek/2:{idx}".encode()
                dek_a1 = seal.derive_state_dek(seed_a, context=ctx_a)
                dek_a2 = seal.derive_state_dek(seed_a, context=ctx_a)
                dek_b = seal.derive_state_dek(seed_a, context=ctx_b)
                assert len(dek_a1) == 32 and dek_a1 == dek_a2 and dek_a1 != dek_b
                seen.add(_vec_digest("seal_hkdf_ok", idx, dek_a1))
            valid_cnt += 1

        elif mode == 4:
            # `kms_seal` truncation at every byte boundary (< len(MAGIC) + 12 + 16 == 37 bytes) & corrupted MAGIC header
            sample_blob = (
                seal.seal_bytes_aesgcm(b"snapshot", dek, aad=aad)
                if has_crypto
                else (seal.MAGIC + rng.randbytes(12 + 16 + 8))
            )
            if idx % 2 == 0:
                cut = idx % 37
                bad_blob = sample_blob[:cut]
            else:
                bad_magic = bytearray(sample_blob)
                bad_magic[idx % len(seal.MAGIC)] ^= 1 + (idx % 127)
                bad_blob = bytes(bad_magic)
            with pytest.raises(ValueError):
                seal.unseal_bytes_aesgcm(bad_blob, dek, aad=aad)
            seen.add(_vec_digest("seal_trunc_magic", idx, bad_blob))
            rej_cnt += 1

        elif mode == 5:
            # `kms_seal` bit-flip in AES-GCM blob (if cryptography present) OR WIF audience parser adversarial fuzzing
            if has_crypto:
                blob_ba = bytearray(seal.seal_bytes_aesgcm(f"sqlite-wal-{idx}".encode(), dek, aad=aad))
                pos = idx % len(blob_ba)
                blob_ba[pos] ^= 1 + (idx % 254)
                with pytest.raises(tag_exc):
                    seal.unseal_bytes_aesgcm(bytes(blob_ba), dek, aad=aad)
                seen.add(_vec_digest("seal_bitflip", idx, pos, bytes(blob_ba)))
            else:
                bad_wif = rng.choice(
                    (
                        f"https://iam.googleapis.com/projects/{idx}/locations/global/workloadIdentityPools/p/providers/t",
                        f"//iam.googleapis.com/projects/notdigits_{idx}/locations/global/workloadIdentityPools/p/providers/t",
                        f"//iam.googleapis.com/projects/{idx}/locations/us-central1/workloadIdentityPools/p/providers/t",
                        f"//iam.googleapis.com/projects/{idx}/locations/global/workloadIdentityPools/p/providers/t#proof=v1z.abc",
                        f"//iam.googleapis.com/projects/{idx}/locations/global/workloadIdentityPools/../p/providers/t",
                        f"//iam.googleapis.com/projects/{idx}/locations/global/workloadIdentityPools/p/providers/t\n",
                    )
                )
                with pytest.raises(ValueError):
                    seal.exchange_sts_token(bad_wif, "tok")
                seen.add(_vec_digest("seal_wif_bad", idx, bad_wif))
            rej_cnt += 1

        elif mode == 6:
            # `kms_seal` AAD/DEK mismatch (if cryptography present) OR KMS CryptoKey resource & seed-store validation
            if has_crypto:
                blob = seal.seal_bytes_aesgcm(f"payload-{idx}".encode(), dek, aad=aad)
                if idx % 2 == 0:
                    with pytest.raises(tag_exc):
                        seal.unseal_bytes_aesgcm(blob, dek, aad=aad + f"-{idx}".encode())
                else:
                    other_dek = seal.derive_state_dek(blake2b256(f"other-seed-{idx}".encode()))
                    with pytest.raises(tag_exc):
                        seal.unseal_bytes_aesgcm(blob, other_dek, aad=aad)
                seen.add(_vec_digest("seal_aad_dek", idx))
            else:
                sub = idx % 4
                with pytest.raises(ValueError):
                    if sub == 0:
                        seal.kms_encrypt_seed("tok", f"projects/p/locations/l/keyRings/r/cryptoKeys/k:evil_{idx}", b"\x11" * 32, b"aad")
                    elif sub == 1:
                        seal.kms_decrypt_seed("tok", f"projects/p/locations/l/keyRings/../r/cryptoKeys/k_{idx}", b"ct", b"aad")
                    elif sub == 2:
                        seal.unseal_or_initialize_master_seed("tok", "projects/p/locations/l/keyRings/r/cryptoKeys/k", "https://e.test", bucket="b", sealed_path=f"/tmp/s{idx}")
                    else:
                        seal.unseal_or_initialize_master_seed("tok", "projects/p/locations/l/keyRings/r/cryptoKeys/k", f"https://e{idx}.test")
                seen.add(_vec_digest("seal_kms_res_bad", idx, sub))
            rej_cnt += 1

        else:
            # `kms_seal` invalid master_seed / DEK lengths & types (`bytearray`, `str`, `int`, wrong byte count)
            sub = idx % 4
            with pytest.raises(ValueError):
                if sub == 0:
                    seal.derive_state_dek(rng.randbytes(rng.choice((0, 16, 31, 33, 64))))
                elif sub == 1:
                    seal.derive_state_dek(bytearray(32))  # type: ignore[arg-type]
                elif sub == 2:
                    seal.exchange_sts_token(f"https://evil.example/pool/{idx}", "tok")
                else:
                    seal.kms_encrypt_seed("tok", "projects/p/locations/l/keyRings/r/cryptoKeys/k", rng.randbytes(31), b"aad")
            seen.add(_vec_digest("seal_key_guard", idx, sub))
            rej_cnt += 1

    _record_target(
        "clearing_dishonor_receipt_and_kms_seal_codec",
        seed=seed,
        unique_count=len(seen),
        valid_count=valid_cnt,
        rejected_count=rej_cnt,
        t0=t0,
    )
