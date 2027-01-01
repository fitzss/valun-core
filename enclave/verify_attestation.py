"""Independent Confidential Space OIDC + offline PKI verifier and CLI.

Verifies the full Intel TDX hardware attestation chain:
  1. Google Attestation JWT signature (OIDC via JWKS and/or offline PKI via x5c -> Google Root CA)
  2. hwmodel == GCP_INTEL_TDX, swname == CONFIDENTIAL_SPACE, secboot == true, dbgstat == disabled-since-boot
  3. Exact pinned container image_digest (when supplied) and valid sha256 digest format
  4. eat_nonce binding caller challenge + persistent bank pubkey + RAM-only ephemeral pubkey fingerprint
  5. Fresh secp256k1 Schnorr signature by the RAM-only ephemeral key over the live clearinghouse state root
"""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import secrets
import sys
import time
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# Share only wire-format primitives. Never use the server's displayed claims or binding.
if __package__:
    from .tee_attestation import (
        EPHEMERAL_KEY_ALG,
        INTEL_QE_VENDOR_ID,
        STATE_RECEIPT_SCHEMA,
        STATE_RECEIPT_SCHEMA_V2,
        TDX_ATTESTATION_KEY_TYPE_ECDSA_P256,
        TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN,
        TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA,
        TDX_QUOTE_VERSION,
        TDX_TDATTRIBUTES_DEBUG_BIT,
        TDX_TEE_TYPE,
        TdxQuoteV4,
        _b64url,
        _json_object,
        _nonce_bytes,
        _opt_hex32,
        _peer_bytes,
        _pq_hybrid_pubkey_bytes,
        build_state_receipt_message,
        build_tdx_reportdata,
        compute_binding_hash,
        compute_ephemeral_binding_hash,
        compute_ephemeral_pubkey_hash,
        compute_pq_binding_hash,
        compute_pq_hybrid_pubkey_hash,
        decode_jwt_unverified,
        decode_tdx_quote_bytes,
        p256_decode_raw_pubkey,
        p256_ecdsa_verify_der,
        p256_ecdsa_verify_raw,
        parse_tdx_quote_header,
        parse_tdx_quote_v4,
    )
else:
    from tee_attestation import (
        EPHEMERAL_KEY_ALG,
        INTEL_QE_VENDOR_ID,
        STATE_RECEIPT_SCHEMA,
        STATE_RECEIPT_SCHEMA_V2,
        TDX_ATTESTATION_KEY_TYPE_ECDSA_P256,
        TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN,
        TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA,
        TDX_QUOTE_VERSION,
        TDX_TDATTRIBUTES_DEBUG_BIT,
        TDX_TEE_TYPE,
        TdxQuoteV4,
        _b64url,
        _json_object,
        _nonce_bytes,
        _opt_hex32,
        _peer_bytes,
        _pq_hybrid_pubkey_bytes,
        build_state_receipt_message,
        build_tdx_reportdata,
        compute_binding_hash,
        compute_ephemeral_binding_hash,
        compute_ephemeral_pubkey_hash,
        compute_pq_binding_hash,
        compute_pq_hybrid_pubkey_hash,
        decode_jwt_unverified,
        decode_tdx_quote_bytes,
        p256_decode_raw_pubkey,
        p256_ecdsa_verify_der,
        p256_ecdsa_verify_raw,
        parse_tdx_quote_header,
        parse_tdx_quote_v4,
    )

EXPECTED_ISSUER = "https://confidentialcomputing.googleapis.com"
OIDC_DISCOVERY_URL = EXPECTED_ISSUER + "/.well-known/openid-configuration"
PKI_ROOT_DISCOVERY_URL = EXPECTED_ISSUER + "/.well-known/attestation-pki-root"
DEFAULT_AUDIENCE = "https://enclave.valun.tech"
EXPECTED_HWMODEL = "GCP_INTEL_TDX"
EXPECTED_SWNAME = "CONFIDENTIAL_SPACE"
EXPECTED_DBGSTAT = "disabled-since-boot"
_SHA256_DER = bytes.fromhex("3031300d060960864801650304020105000420")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ALLOWED_PKI_ROOT_HOSTS = frozenset({"confidentialcomputing.googleapis.com", "pki.goog"})

# secp256k1 domain parameters for zero-dependency Strong Fiat-Shamir Schnorr verification
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


class AttestationVerificationError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class AttestationVerificationResult:
    issuer: str
    audience: str
    kid: str | None
    iat: int | float
    exp: int | float
    verified_at: int
    hwmodel: str
    swname: str
    secboot: bool
    dbgstat: str
    image_digest: str
    caller_nonce_hex: str
    peer_pubkey_hex: str
    binding_hash: str
    digest_pinned: bool = True
    ephemeral_pubkey_hex: str | None = None
    ephemeral_pubkey_sha256: str | None = None
    pq_hybrid_pubkey_sha256: str | None = None
    state_root_hex: str | None = None
    state_signature_verified: bool = False
    state_receipt_schema: str | None = None
    l1_vault_nft_id: str | None = None
    l1_vault_r8_hex: str | None = None
    l1_anchor_height: int | None = None
    l1_anchor_block_hash: str | None = None
    l1_anchor_verified: bool = False
    l1_client_crosscheck_verified: bool = False
    token_type: str = "OIDC"
    pki_verified: bool = False
    dcap_verified: bool = False
    dcap_mrtd_hex: str | None = None
    dcap_tcb_status: str | None = None
    dcap_fmspc_hex: str | None = None
    ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Offline Zero-Dependency Intel TDX DCAP v4 / PCK X.509 / CRL / TCB Verifier
# ---------------------------------------------------------------------------

_OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
_OID_PRIME256V1 = "1.2.840.10045.3.1.7"
_OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2"
_OID_ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3"
_OID_COMMON_NAME = "2.5.4.3"
_OID_EXT_SUBJECT_KEY_ID = "2.5.29.14"
_OID_EXT_KEY_USAGE = "2.5.29.15"
_OID_EXT_SUBJECT_ALT_NAME = "2.5.29.17"
_OID_EXT_BASIC_CONSTRAINTS = "2.5.29.19"
_OID_EXT_CRL_NUMBER = "2.5.29.20"
_OID_EXT_CRL_DIST_POINTS = "2.5.29.31"
_OID_EXT_AUTH_KEY_ID = "2.5.29.35"
_OID_EXT_EXTENDED_KEY_USAGE = "2.5.29.37"
_OID_INTEL_SGX_EXT = "1.2.840.113741.1.13.1"
_OID_INTEL_SGX_PPID = "1.2.840.113741.1.13.1.1"
_OID_INTEL_SGX_TCB = "1.2.840.113741.1.13.1.2"
_OID_INTEL_SGX_PCEID = "1.2.840.113741.1.13.1.3"
_OID_INTEL_SGX_FMSPC = "1.2.840.113741.1.13.1.4"
_OID_INTEL_SGX_TYPE = "1.2.840.113741.1.13.1.5"
_OID_INTEL_SGX_TCB_PCESVN = "1.2.840.113741.1.13.1.2.17"
_OID_INTEL_SGX_TCB_CPUSVN = "1.2.840.113741.1.13.1.2.18"

_RECOGNIZED_X509_CRITICAL_OIDS = frozenset({
    _OID_EXT_BASIC_CONSTRAINTS,
    _OID_EXT_KEY_USAGE,
    _OID_EXT_EXTENDED_KEY_USAGE,
    _OID_EXT_SUBJECT_KEY_ID,
    _OID_EXT_AUTH_KEY_ID,
    _OID_EXT_SUBJECT_ALT_NAME,
    _OID_EXT_CRL_DIST_POINTS,
    _OID_INTEL_SGX_EXT,
})
_RECOGNIZED_CRL_CRITICAL_OIDS = frozenset({
    _OID_EXT_AUTH_KEY_ID,
    _OID_EXT_CRL_NUMBER,
})
_HEX48_RE = re.compile(r"^[0-9a-fA-F]{96}$")
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX16_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX8_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_HEX6_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_HEX4_RE = re.compile(r"^[0-9a-fA-F]{8}$")
_HEX2_RE = re.compile(r"^[0-9a-fA-F]{4}$")
_ISO8601_UTC_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?Z$")
_ASN1_MAX_DEPTH = 32


@dataclass(frozen=True)
class SgxPckExtensions:
    ppid: bytes
    pce_id: bytes
    fmspc: bytes
    cpusvn: bytes
    pce_svn: int
    sgx_tcb_components: tuple[int, ...]
    sgx_type: int | None = None


@dataclass(frozen=True)
class X509Certificate:
    version: int
    serial_number: int
    signature_algorithm_oid: str
    issuer_der: bytes
    subject_der: bytes
    subject_cn: str | None
    not_before: int
    not_after: int
    pubkey_algorithm_oid: str
    pubkey_curve_oid: str | None
    pubkey_raw64: bytes | None
    basic_constraints_ca: bool | None
    basic_constraints_path_len: int | None
    key_usage_digital_signature: bool | None
    key_usage_key_cert_sign: bool | None
    key_usage_crl_sign: bool | None
    sgx_pck_ext: SgxPckExtensions | None
    tbs_der: bytes
    signature_der: bytes
    raw_der: bytes
    sha256_hex: str


@dataclass(frozen=True)
class X509Crl:
    version: int
    signature_algorithm_oid: str
    issuer_der: bytes
    this_update: int
    next_update: int | None
    revoked_serials: frozenset[int]
    tbs_der: bytes
    signature_der: bytes
    raw_der: bytes


@dataclass(frozen=True)
class TdxDcapPolicy:
    expected_mrtd: str | None = None
    expected_rtmr0: str | None = None
    expected_rtmr1: str | None = None
    expected_rtmr2: str | None = None
    expected_rtmr3: str | None = None
    expected_mrseam: str | None = None
    expected_mrsignerseam: str | None = None
    expected_mrconfigid: str | None = None
    expected_mrowner: str | None = None
    expected_mrownerconfig: str | None = None
    allowed_tcb_statuses: frozenset[str] = frozenset({"UpToDate"})
    allowed_qe_tcb_statuses: frozenset[str] = frozenset({"UpToDate"})
    require_crls: bool = True
    require_tcb_info: bool = True
    require_qe_identity: bool = False
    require_rtmrs: bool = True
    allow_unpinned_measurements: bool = False
    allow_debug_td: bool = False
    revoked_cert_serials: frozenset[int] = frozenset()
    revoked_fmspcs: frozenset[str] = frozenset()
    reportdata_encoding: str = "any"

    @classmethod
    def from_release_measurements(
        cls,
        source: Path | str | dict[str, Any],
        **overrides: Any,
    ) -> "TdxDcapPolicy":
        """Load pinned `tdx_mrtd` and `rtmr0..3` from an `enclave/RELEASE_MEASUREMENTS.json` manifest."""
        if isinstance(source, (Path, str)):
            obj = _json_object(Path(source).read_bytes())
        elif isinstance(source, dict):
            obj = source
        else:
            raise AttestationVerificationError("E_DCAP_POLICY", "release measurements source must be a path or dict")
        release = obj.get("release") if isinstance(obj.get("release"), dict) else obj
        meas = release.get("measurements") if isinstance(release, dict) else None
        if not isinstance(meas, dict):
            raise AttestationVerificationError("E_DCAP_POLICY", "missing measurements object in release manifest")
        params: dict[str, Any] = {
            "expected_mrtd": meas.get("tdx_mrtd"),
            "expected_rtmr0": meas.get("rtmr0"),
            "expected_rtmr1": meas.get("rtmr1"),
            "expected_rtmr2": meas.get("rtmr2"),
            "expected_rtmr3": meas.get("rtmr3"),
        }
        params.update(overrides)
        return cls(**params)


@dataclass(frozen=True)
class TdxDcapCollateral:
    intel_root_ca_pem: bytes
    pck_crl_pem: bytes | None = None
    root_ca_crl_pem: bytes | None = None
    tcb_info_json: bytes | str | dict[str, Any] | None = None
    tcb_signing_cert_pem: bytes | None = None
    qe_identity_json: bytes | str | dict[str, Any] | None = None


@dataclass(frozen=True)
class TdxDcapVerificationResult:
    quote_version: int
    tee_type: int
    attestation_key_type: int
    qe_vendor_id_hex: str
    mrtd_hex: str
    rtmr0_hex: str
    rtmr1_hex: str
    rtmr2_hex: str
    rtmr3_hex: str
    mrseam_hex: str
    mrsignerseam_hex: str
    tdattributes: int
    tee_tcb_svn_hex: str
    reportdata_hex: str
    binding_hash: str
    binding_version: int
    fmspc_hex: str
    pce_id_hex: str
    pce_svn: int
    cpusvn_hex: str
    pck_leaf_sha256: str
    pck_leaf_serial: int
    pck_chain_verified: bool
    crls_verified: bool
    tcb_status: str | None
    tcb_date: str | None
    tcb_evaluation_data_number: int | None
    qe_tcb_status: str | None
    qe_isv_svn: int
    verified_at: int
    ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _der_read_tlv(data: bytes, pos: int, end: int) -> tuple[int, bytes, bytes, int]:
    """Read one strict DER Tag-Length-Value tuple `(tag, value, raw_tlv, next_pos)`."""
    if pos >= end:
        raise ValueError("truncated ASN.1 DER element")
    start = pos
    tag = data[pos]
    if (tag & 0x1F) == 0x1F:
        raise ValueError("high-tag-number ASN.1 form unsupported")
    pos += 1
    if pos >= end:
        raise ValueError("truncated ASN.1 DER length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise ValueError("indefinite ASN.1 length forbidden in DER")
    else:
        nbytes = first & 0x7F
        if nbytes > 4 or pos + nbytes > end:
            raise ValueError("invalid ASN.1 DER length field")
        if data[pos] == 0x00:
            raise ValueError("non-minimal ASN.1 DER length")
        length = int.from_bytes(data[pos : pos + nbytes], "big")
        if length < 0x80:
            raise ValueError("non-minimal ASN.1 DER long-form length")
        pos += nbytes
    val_end = pos + length
    if val_end > end:
        raise ValueError("ASN.1 DER value exceeds bounds")
    return tag, data[pos:val_end], data[start:val_end], val_end


def _der_parse_children(data: bytes, *, depth: int = 0) -> list[tuple[int, bytes, bytes]]:
    if depth > _ASN1_MAX_DEPTH:
        raise ValueError("ASN.1 DER nesting too deep")
    out: list[tuple[int, bytes, bytes]] = []
    pos = 0
    end = len(data)
    while pos < end:
        tag, val, raw, pos = _der_read_tlv(data, pos, end)
        out.append((tag, val, raw))
    return out


def _der_parse_oid(value: bytes) -> str:
    if not value:
        raise ValueError("empty ASN.1 OID")
    first = value[0]
    arcs = [first // 40 if first < 80 else 2, first % 40 if first < 80 else first - 80]
    acc = 0
    in_arc = False
    for b in value[1:]:
        if not in_arc and b == 0x80:
            raise ValueError("non-minimal ASN.1 OID subidentifier")
        in_arc = True
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
            in_arc = False
    if in_arc:
        raise ValueError("truncated ASN.1 OID subidentifier")
    return ".".join(str(x) for x in arcs)


def _der_parse_int(value: bytes, *, non_negative: bool = False) -> int:
    if not value:
        raise ValueError("empty ASN.1 INTEGER")
    if len(value) > 1:
        if value[0] == 0x00 and (value[1] & 0x80) == 0:
            raise ValueError("non-minimal ASN.1 INTEGER leading zero")
        if value[0] == 0xFF and (value[1] & 0x80) != 0:
            raise ValueError("non-minimal ASN.1 INTEGER leading 0xFF")
    num = int.from_bytes(value, "big", signed=True)
    if non_negative and num < 0:
        raise ValueError("expected non-negative ASN.1 INTEGER")
    return num


def _der_parse_bitstring(value: bytes, *, require_zero_unused: bool = False) -> tuple[bytes, int]:
    if not value:
        raise ValueError("empty ASN.1 BIT STRING")
    unused = value[0]
    if unused > 7:
        raise ValueError("invalid ASN.1 BIT STRING unused-bits count")
    body = value[1:]
    if not body and unused != 0:
        raise ValueError("empty ASN.1 BIT STRING with non-zero unused bits")
    if body and unused and (body[-1] & ((1 << unused) - 1)) != 0:
        raise ValueError("non-zero padding bits in ASN.1 BIT STRING")
    if require_zero_unused and unused != 0:
        raise ValueError("expected byte-aligned ASN.1 BIT STRING")
    return body, unused


def _bitstring_bit_set(body: bytes, unused: int, bit_index: int) -> bool:
    total_bits = len(body) * 8 - unused
    if bit_index < 0 or bit_index >= total_bits:
        return False
    return bool(body[bit_index // 8] & (0x80 >> (bit_index % 8)))


def _der_parse_time(tag: int, value: bytes) -> int:
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("non-ASCII ASN.1 time") from exc
    if tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
        if not re.fullmatch(r"\d{12}Z", text):
            raise ValueError("malformed ASN.1 UTCTime")
        yy = int(text[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        month, day = int(text[2:4]), int(text[4:6])
        hour, minute, second = int(text[6:8]), int(text[8:10]), int(text[10:12])
    elif tag == 0x18:  # GeneralizedTime: YYYYMMDDHHMMSSZ
        if not re.fullmatch(r"\d{14}Z", text):
            raise ValueError("malformed ASN.1 GeneralizedTime")
        year, month, day = int(text[0:4]), int(text[4:6]), int(text[6:8])
        hour, minute, second = int(text[8:10]), int(text[10:12]), int(text[12:14])
    else:
        raise ValueError(f"unexpected ASN.1 time tag 0x{tag:02x}")
    dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    return int(dt.timestamp())


def _parse_iso8601_utc(value: Any) -> int:
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO-8601 UTC string")
    m = _ISO8601_UTC_RE.fullmatch(value)
    if not m:
        raise ValueError(f"malformed ISO-8601 UTC timestamp: {value!r}")
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    return int(dt.timestamp())


def _extract_pem_blocks(raw: bytes, label: str, *, allow_trailing_nul: bool = False) -> list[bytes]:
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("PEM input must be bytes")
    data = bytes(raw)
    if allow_trailing_nul:
        data = data.rstrip(b"\x00")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"non-ASCII bytes in {label} PEM") from exc
    begin_marker = f"-----BEGIN {label}-----"
    end_marker = f"-----END {label}-----"
    blocks: list[bytes] = []
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            break
        if not text.startswith(begin_marker, pos):
            raise ValueError(f"unexpected non-PEM content before {begin_marker}")
        body_start = pos + len(begin_marker)
        end_idx = text.find(end_marker, body_start)
        if end_idx == -1:
            raise ValueError(f"unterminated PEM block for {label}")
        b64_body = "".join(text[body_start:end_idx].split())
        if not b64_body:
            raise ValueError(f"empty PEM block for {label}")
        try:
            blocks.append(base64.b64decode(b64_body, validate=True))
        except Exception as exc:
            raise ValueError(f"invalid base64 inside {label} PEM block") from exc
        pos = end_idx + len(end_marker)
    if not blocks:
        raise ValueError(f"no {label} PEM blocks found")
    return blocks


def _parse_alg_id(seq_val: bytes) -> tuple[str, str | None]:
    items = _der_parse_children(seq_val, depth=2)
    if not (1 <= len(items) <= 2) or items[0][0] != 0x06:
        raise ValueError("malformed ASN.1 AlgorithmIdentifier")
    oid = _der_parse_oid(items[0][1])
    param_oid: str | None = None
    if len(items) == 2:
        ptag, pval, _ = items[1]
        if ptag == 0x06:
            param_oid = _der_parse_oid(pval)
        elif ptag != 0x05 or pval != b"":
            raise ValueError("unsupported AlgorithmIdentifier parameter")
    return oid, param_oid


def _extract_subject_cn(name_val: bytes) -> str | None:
    for rdn_tag, rdn_val, _ in _der_parse_children(name_val, depth=2):
        if rdn_tag != 0x31:
            raise ValueError("expected SET in X.509 Name")
        for atv_tag, atv_val, _ in _der_parse_children(rdn_val, depth=3):
            if atv_tag != 0x30:
                raise ValueError("expected SEQUENCE in AttributeTypeAndValue")
            pair = _der_parse_children(atv_val, depth=4)
            if len(pair) != 2 or pair[0][0] != 0x06:
                raise ValueError("malformed AttributeTypeAndValue")
            if _der_parse_oid(pair[0][1]) == _OID_COMMON_NAME:
                vtag, vval = pair[1][0], pair[1][1]
                if vtag == 0x1E:  # BMPString
                    return vval.decode("utf-16-be", errors="strict")
                return vval.decode("utf-8", errors="strict")
    return None


def _parse_sgx_pck_extensions(ext_octets: bytes) -> SgxPckExtensions:
    tag, seq_val, _, next_pos = _der_read_tlv(ext_octets, 0, len(ext_octets))
    if tag != 0x30 or next_pos != len(ext_octets):
        raise ValueError("Intel SGX PCK extension must be a single DER SEQUENCE")
    seen: set[str] = set()
    ppid: bytes | None = None
    pce_id: bytes | None = None
    fmspc: bytes | None = None
    cpusvn: bytes | None = None
    pce_svn: int | None = None
    sgx_comps: dict[int, int] = {}
    sgx_type: int | None = None

    for item_tag, item_val, _ in _der_parse_children(seq_val, depth=3):
        if item_tag != 0x30:
            raise ValueError("malformed SGX extension entry")
        pair = _der_parse_children(item_val, depth=4)
        if len(pair) != 2 or pair[0][0] != 0x06:
            raise ValueError("SGX extension entry must be {OID, value}")
        oid = _der_parse_oid(pair[0][1])
        if oid in seen:
            raise ValueError(f"duplicate SGX extension OID {oid}")
        seen.add(oid)
        vtag, vval, _ = pair[1]
        if oid == _OID_INTEL_SGX_PPID:
            if vtag != 0x04 or len(vval) != 16:
                raise ValueError("SGX PPID must be 16-byte OCTET STRING")
            ppid = vval
        elif oid == _OID_INTEL_SGX_PCEID:
            if vtag != 0x04 or len(vval) != 2:
                raise ValueError("SGX PCEID must be 2-byte OCTET STRING")
            pce_id = vval
        elif oid == _OID_INTEL_SGX_FMSPC:
            if vtag != 0x04 or len(vval) != 6:
                raise ValueError("SGX FMSPC must be 6-byte OCTET STRING")
            fmspc = vval
        elif oid == _OID_INTEL_SGX_TYPE:
            if vtag != 0x0A:
                raise ValueError("SGX Type must be ENUMERATED")
            sgx_type = _der_parse_int(vval, non_negative=True)
        elif oid == "1.2.840.113741.1.13.1.6":
            if vtag != 0x04 or len(vval) != 16:
                raise ValueError("SGX Platform Instance ID must be 16-byte OCTET STRING")
        elif oid == "1.2.840.113741.1.13.1.7":
            if vtag != 0x30:
                raise ValueError("SGX Configuration extension must be SEQUENCE")
        elif oid == _OID_INTEL_SGX_TCB:
            if vtag != 0x30:
                raise ValueError("SGX TCB extension must be SEQUENCE")
            tcb_seen: set[str] = set()
            for t_tag, t_val, _ in _der_parse_children(vval, depth=5):
                if t_tag != 0x30:
                    raise ValueError("malformed SGX TCB entry")
                t_pair = _der_parse_children(t_val, depth=6)
                if len(t_pair) != 2 or t_pair[0][0] != 0x06:
                    raise ValueError("SGX TCB entry must be {OID, value}")
                toid = _der_parse_oid(t_pair[0][1])
                if toid in tcb_seen:
                    raise ValueError(f"duplicate SGX TCB OID {toid}")
                tcb_seen.add(toid)
                tv_tag, tv_val, _ = t_pair[1]
                if toid == _OID_INTEL_SGX_TCB_PCESVN:
                    if tv_tag != 0x02:
                        raise ValueError("SGX PCESVN must be INTEGER")
                    pce_svn = _der_parse_int(tv_val, non_negative=True)
                    if not (0 <= pce_svn <= 65535):
                        raise ValueError("SGX PCESVN out of uint16 range")
                elif toid == _OID_INTEL_SGX_TCB_CPUSVN:
                    if tv_tag != 0x04 or len(tv_val) != 16:
                        raise ValueError("SGX CPUSVN must be 16-byte OCTET STRING")
                    cpusvn = tv_val
                elif toid.startswith(_OID_INTEL_SGX_TCB + "."):
                    suffix = toid[len(_OID_INTEL_SGX_TCB) + 1 :]
                    if suffix.isdigit() and 1 <= int(suffix) <= 16:
                        if tv_tag != 0x02:
                            raise ValueError(f"SGX TCB component {suffix} must be INTEGER")
                        comp = _der_parse_int(tv_val, non_negative=True)
                        if not (0 <= comp <= 255):
                            raise ValueError(f"SGX TCB component {suffix} out of uint8 range")
                        sgx_comps[int(suffix)] = comp

    if ppid is None or pce_id is None or fmspc is None or cpusvn is None or pce_svn is None or len(sgx_comps) != 16:
        raise ValueError("incomplete Intel SGX PCK extension fields")
    return SgxPckExtensions(
        ppid=ppid,
        pce_id=pce_id,
        fmspc=fmspc,
        cpusvn=cpusvn,
        pce_svn=pce_svn,
        sgx_tcb_components=tuple(sgx_comps[i] for i in range(1, 17)),
        sgx_type=sgx_type,
    )


def parse_x509_der(raw_der: bytes | bytearray) -> X509Certificate:
    """Strictly parse a DER-encoded X.509 v3 certificate in pure stdlib Python."""
    if not isinstance(raw_der, (bytes, bytearray)) or not raw_der:
        raise ValueError("empty X.509 DER certificate")
    data = bytes(raw_der)
    top_tag, top_val, _, next_pos = _der_read_tlv(data, 0, len(data))
    if top_tag != 0x30 or next_pos != len(data):
        raise ValueError("X.509 certificate must be a single DER SEQUENCE")
    top_items = _der_parse_children(top_val, depth=1)
    if len(top_items) != 3:
        raise ValueError("X.509 Certificate must contain tbsCertificate, signatureAlgorithm, signatureValue")
    tbs_tag, tbs_val, tbs_raw = top_items[0]
    outer_alg_tag, outer_alg_val, outer_alg_raw = top_items[1]
    sig_tag, sig_val, _ = top_items[2]
    if tbs_tag != 0x30 or outer_alg_tag != 0x30 or sig_tag != 0x03:
        raise ValueError("malformed top-level X.509 Certificate fields")
    outer_sig_oid, _ = _parse_alg_id(outer_alg_val)
    sig_der, _ = _der_parse_bitstring(sig_val, require_zero_unused=True)

    tbs_items = _der_parse_children(tbs_val, depth=1)
    idx = 0
    if idx < len(tbs_items) and tbs_items[idx][0] == 0xA0:
        ver_children = _der_parse_children(tbs_items[idx][1], depth=2)
        if len(ver_children) != 1 or ver_children[0][0] != 0x02:
            raise ValueError("malformed X.509 version")
        version = _der_parse_int(ver_children[0][1], non_negative=True)
        idx += 1
    else:
        version = 0
    if version != 2:
        raise ValueError("X.509 v3 certificate required")
    if idx + 6 > len(tbs_items):
        raise ValueError("truncated X.509 TBSCertificate")

    ser_tag, ser_val, _ = tbs_items[idx]
    if ser_tag != 0x02:
        raise ValueError("expected INTEGER serialNumber")
    serial_number = _der_parse_int(ser_val, non_negative=True)
    if serial_number <= 0:
        raise ValueError("X.509 serialNumber must be strictly positive")
    idx += 1

    tbs_alg_tag, _, tbs_alg_raw = tbs_items[idx]
    if tbs_alg_tag != 0x30 or tbs_alg_raw != outer_alg_raw:
        raise ValueError("X.509 tbsCertificate.signature does not match outer signatureAlgorithm")
    idx += 1

    iss_tag, _, iss_raw = tbs_items[idx]
    if iss_tag != 0x30:
        raise ValueError("expected SEQUENCE issuer")
    idx += 1

    val_tag, val_val, _ = tbs_items[idx]
    if val_tag != 0x30:
        raise ValueError("expected SEQUENCE validity")
    val_children = _der_parse_children(val_val, depth=2)
    if len(val_children) != 2:
        raise ValueError("X.509 Validity must have notBefore and notAfter")
    not_before = _der_parse_time(val_children[0][0], val_children[0][1])
    not_after = _der_parse_time(val_children[1][0], val_children[1][1])
    if not_before >= not_after:
        raise ValueError("X.509 notAfter must follow notBefore")
    idx += 1

    sub_tag, sub_val, sub_raw = tbs_items[idx]
    if sub_tag != 0x30:
        raise ValueError("expected SEQUENCE subject")
    subject_cn = _extract_subject_cn(sub_val)
    idx += 1

    spki_tag, spki_val, _ = tbs_items[idx]
    if spki_tag != 0x30:
        raise ValueError("expected SEQUENCE subjectPublicKeyInfo")
    spki_children = _der_parse_children(spki_val, depth=2)
    if len(spki_children) != 2 or spki_children[0][0] != 0x30 or spki_children[1][0] != 0x03:
        raise ValueError("malformed SubjectPublicKeyInfo")
    pk_alg_oid, pk_curve_oid = _parse_alg_id(spki_children[0][1])
    pk_bits, _ = _der_parse_bitstring(spki_children[1][1], require_zero_unused=True)
    pubkey_raw64: bytes | None = None
    if pk_alg_oid == _OID_EC_PUBLIC_KEY and pk_curve_oid == _OID_PRIME256V1:
        if len(pk_bits) != 65 or pk_bits[0] != 0x04:
            raise ValueError("expected 65-byte uncompressed P-256 public key in SPKI")
        p256_decode_raw_pubkey(pk_bits)
        pubkey_raw64 = pk_bits[1:]
    idx += 1

    bc_ca: bool | None = None
    bc_path_len: int | None = None
    ku_ds: bool | None = None
    ku_kcs: bool | None = None
    ku_crl: bool | None = None
    sgx_ext: SgxPckExtensions | None = None

    while idx < len(tbs_items):
        etag, eval_, _ = tbs_items[idx]
        idx += 1
        if etag in (0x81, 0x82):  # issuerUniqueID / subjectUniqueID
            continue
        if etag != 0xA3:
            raise ValueError(f"unexpected tag 0x{etag:02x} in TBSCertificate")
        if idx != len(tbs_items):
            raise ValueError("unexpected elements after X.509 extensions")
        ext_outer = _der_parse_children(eval_, depth=2)
        if len(ext_outer) != 1 or ext_outer[0][0] != 0x30:
            raise ValueError("malformed X.509 Extensions wrapper")
        seen_ext_oids: set[str] = set()
        for ex_tag, ex_val, _ in _der_parse_children(ext_outer[0][1], depth=3):
            if ex_tag != 0x30:
                raise ValueError("expected SEQUENCE for X.509 Extension")
            ex_parts = _der_parse_children(ex_val, depth=4)
            if len(ex_parts) == 2:
                oid_item, oct_item = ex_parts
                critical = False
            elif len(ex_parts) == 3 and ex_parts[1][0] == 0x01:
                oid_item, crit_item, oct_item = ex_parts
                if len(crit_item[1]) != 1 or crit_item[1][0] not in (0x00, 0xFF):
                    raise ValueError("malformed BOOLEAN in X.509 Extension critical flag")
                critical = crit_item[1][0] == 0xFF
            else:
                raise ValueError("malformed X.509 Extension structure")
            if oid_item[0] != 0x06 or oct_item[0] != 0x04:
                raise ValueError("malformed X.509 Extension OID or extnValue")
            ext_oid = _der_parse_oid(oid_item[1])
            if ext_oid in seen_ext_oids:
                raise ValueError(f"duplicate X.509 extension OID {ext_oid}")
            seen_ext_oids.add(ext_oid)
            if critical and ext_oid not in _RECOGNIZED_X509_CRITICAL_OIDS:
                raise ValueError(f"unrecognized critical X.509 extension {ext_oid}")
            ext_octets = oct_item[1]
            if ext_oid == _OID_EXT_BASIC_CONSTRAINTS:
                b_tag, b_val, _, b_end = _der_read_tlv(ext_octets, 0, len(ext_octets))
                if b_tag != 0x30 or b_end != len(ext_octets):
                    raise ValueError("malformed BasicConstraints")
                b_items = _der_parse_children(b_val, depth=5)
                bc_ca = False
                bc_path_len = None
                b_idx = 0
                if b_idx < len(b_items) and b_items[b_idx][0] == 0x01:
                    if len(b_items[b_idx][1]) != 1 or b_items[b_idx][1][0] not in (0x00, 0xFF):
                        raise ValueError("malformed BasicConstraints.cA")
                    bc_ca = b_items[b_idx][1][0] == 0xFF
                    b_idx += 1
                if b_idx < len(b_items) and b_items[b_idx][0] == 0x02:
                    bc_path_len = _der_parse_int(b_items[b_idx][1], non_negative=True)
                    if not bc_ca:
                        raise ValueError("BasicConstraints.pathLenConstraint set on non-CA cert")
                    b_idx += 1
                if b_idx != len(b_items):
                    raise ValueError("unexpected elements in BasicConstraints")
            elif ext_oid == _OID_EXT_KEY_USAGE:
                ku_tag, ku_val, _, ku_end = _der_read_tlv(ext_octets, 0, len(ext_octets))
                if ku_tag != 0x03 or ku_end != len(ext_octets):
                    raise ValueError("malformed KeyUsage")
                ku_body, ku_unused = _der_parse_bitstring(ku_val)
                ku_ds = _bitstring_bit_set(ku_body, ku_unused, 0)
                ku_kcs = _bitstring_bit_set(ku_body, ku_unused, 5)
                ku_crl = _bitstring_bit_set(ku_body, ku_unused, 6)
            elif ext_oid == _OID_INTEL_SGX_EXT:
                sgx_ext = _parse_sgx_pck_extensions(ext_octets)

    return X509Certificate(
        version=version,
        serial_number=serial_number,
        signature_algorithm_oid=outer_sig_oid,
        issuer_der=iss_raw,
        subject_der=sub_raw,
        subject_cn=subject_cn,
        not_before=not_before,
        not_after=not_after,
        pubkey_algorithm_oid=pk_alg_oid,
        pubkey_curve_oid=pk_curve_oid,
        pubkey_raw64=pubkey_raw64,
        basic_constraints_ca=bc_ca,
        basic_constraints_path_len=bc_path_len,
        key_usage_digital_signature=ku_ds,
        key_usage_key_cert_sign=ku_kcs,
        key_usage_crl_sign=ku_crl,
        sgx_pck_ext=sgx_ext,
        tbs_der=tbs_raw,
        signature_der=sig_der,
        raw_der=data,
        sha256_hex=hashlib.sha256(data).hexdigest(),
    )


def parse_x509_pem_chain(pem_bytes: bytes | bytearray) -> list[X509Certificate]:
    """Parse one or more PEM-encoded X.509 v3 certificates (or a single raw DER certificate)."""
    raw = bytes(pem_bytes)
    if b"BEGIN CERTIFICATE" in raw:
        der_list = _extract_pem_blocks(raw, "CERTIFICATE", allow_trailing_nul=True)
        return [parse_x509_der(d) for d in der_list]
    return [parse_x509_der(raw)]


def parse_x509_crl(raw_crl: bytes | bytearray) -> X509Crl:
    """Strictly parse a PEM or DER X.509 v2 Certificate Revocation List in pure stdlib Python."""
    if not isinstance(raw_crl, (bytes, bytearray)) or not raw_crl:
        raise ValueError("empty X.509 CRL")
    raw = bytes(raw_crl)
    if b"BEGIN X509 CRL" in raw:
        blocks = _extract_pem_blocks(raw, "X509 CRL", allow_trailing_nul=True)
        if len(blocks) != 1:
            raise ValueError("expected exactly one X509 CRL PEM block")
        der = blocks[0]
    else:
        der = raw
    top_tag, top_val, _, next_pos = _der_read_tlv(der, 0, len(der))
    if top_tag != 0x30 or next_pos != len(der):
        raise ValueError("X.509 CRL must be a single DER SEQUENCE")
    top_items = _der_parse_children(top_val, depth=1)
    if len(top_items) != 3:
        raise ValueError("X.509 CertificateList must have tbsCertList, signatureAlgorithm, signatureValue")
    tbs_tag, tbs_val, tbs_raw = top_items[0]
    outer_alg_tag, outer_alg_val, outer_alg_raw = top_items[1]
    sig_tag, sig_val, _ = top_items[2]
    if tbs_tag != 0x30 or outer_alg_tag != 0x30 or sig_tag != 0x03:
        raise ValueError("malformed top-level X.509 CRL fields")
    outer_sig_oid, _ = _parse_alg_id(outer_alg_val)
    sig_der, _ = _der_parse_bitstring(sig_val, require_zero_unused=True)

    tbs_items = _der_parse_children(tbs_val, depth=1)
    idx = 0
    version = 0
    if idx < len(tbs_items) and tbs_items[idx][0] == 0x02:
        version = _der_parse_int(tbs_items[idx][1], non_negative=True)
        if version not in (0, 1):
            raise ValueError("unsupported X.509 CRL version")
        idx += 1
    if idx + 3 > len(tbs_items):
        raise ValueError("truncated TBSCertList")
    tbs_alg_tag, _, tbs_alg_raw = tbs_items[idx]
    if tbs_alg_tag != 0x30 or tbs_alg_raw != outer_alg_raw:
        raise ValueError("CRL tbsCertList.signature does not match outer signatureAlgorithm")
    idx += 1
    iss_tag, _, iss_raw = tbs_items[idx]
    if iss_tag != 0x30:
        raise ValueError("expected SEQUENCE CRL issuer")
    idx += 1
    this_update = _der_parse_time(tbs_items[idx][0], tbs_items[idx][1])
    idx += 1
    next_update: int | None = None
    if idx < len(tbs_items) and tbs_items[idx][0] in (0x17, 0x18):
        next_update = _der_parse_time(tbs_items[idx][0], tbs_items[idx][1])
        idx += 1
    revoked: set[int] = set()
    if idx < len(tbs_items) and tbs_items[idx][0] == 0x30:
        for entry_tag, entry_val, _ in _der_parse_children(tbs_items[idx][1], depth=2):
            if entry_tag != 0x30:
                raise ValueError("malformed revokedCertificate entry")
            e_parts = _der_parse_children(entry_val, depth=3)
            if len(e_parts) < 2 or e_parts[0][0] != 0x02 or e_parts[1][0] not in (0x17, 0x18):
                raise ValueError("malformed revokedCertificate serial or revocationDate")
            rev_serial = _der_parse_int(e_parts[0][1], non_negative=True)
            _der_parse_time(e_parts[1][0], e_parts[1][1])
            if len(e_parts) == 3:
                if e_parts[2][0] != 0x30:
                    raise ValueError("malformed crlEntryExtensions")
                for ce_tag, ce_val, _ in _der_parse_children(e_parts[2][1], depth=4):
                    if ce_tag != 0x30:
                        raise ValueError("malformed crlEntryExtension")
                    ce_parts = _der_parse_children(ce_val, depth=5)
                    if len(ce_parts) == 3 and ce_parts[1][0] == 0x01 and ce_parts[1][1] == b"\xff":
                        raise ValueError(f"unrecognized critical CRL entry extension {_der_parse_oid(ce_parts[0][1])}")
            elif len(e_parts) > 3:
                raise ValueError("extra elements in revokedCertificate entry")
            revoked.add(rev_serial)
        idx += 1
    if idx < len(tbs_items) and tbs_items[idx][0] == 0xA0:
        ext_wrap = _der_parse_children(tbs_items[idx][1], depth=2)
        if len(ext_wrap) != 1 or ext_wrap[0][0] != 0x30:
            raise ValueError("malformed crlExtensions")
        for ce_tag, ce_val, _ in _der_parse_children(ext_wrap[0][1], depth=3):
            if ce_tag != 0x30:
                raise ValueError("malformed crlExtension")
            ce_parts = _der_parse_children(ce_val, depth=4)
            if len(ce_parts) == 3 and ce_parts[1][0] == 0x01 and ce_parts[1][1] == b"\xff":
                coid = _der_parse_oid(ce_parts[0][1])
                if coid not in _RECOGNIZED_CRL_CRITICAL_OIDS:
                    raise ValueError(f"unrecognized critical CRL extension {coid}")
        idx += 1
    if idx != len(tbs_items):
        raise ValueError("unexpected trailing elements in TBSCertList")
    return X509Crl(
        version=version,
        signature_algorithm_oid=outer_sig_oid,
        issuer_der=iss_raw,
        this_update=this_update,
        next_update=next_update,
        revoked_serials=frozenset(revoked),
        tbs_der=tbs_raw,
        signature_der=sig_der,
        raw_der=der,
    )


def _sig_oid_to_hash_alg(sig_oid: str) -> str:
    if sig_oid == _OID_ECDSA_WITH_SHA256:
        return "sha256"
    if sig_oid == _OID_ECDSA_WITH_SHA384:
        return "sha384"
    raise AttestationVerificationError("E_DCAP_PKI_CHAIN", f"unsupported X.509 signature algorithm OID {sig_oid}")


def _verify_x509_p256_cert_signature(child: X509Certificate, parent: X509Certificate, label: str) -> None:
    if child.issuer_der != parent.subject_der:
        raise AttestationVerificationError("E_DCAP_PKI_CHAIN", f"{label} issuer DN mismatch")
    if parent.pubkey_raw64 is None:
        raise AttestationVerificationError("E_DCAP_PKI_CHAIN", f"{label} parent lacks ECDSA-P256 public key")
    hash_alg = _sig_oid_to_hash_alg(child.signature_algorithm_oid)
    if not p256_ecdsa_verify_der(child.tbs_der, child.signature_der, parent.pubkey_raw64, hash_alg=hash_alg):
        raise AttestationVerificationError("E_DCAP_PKI_CHAIN", f"{label} ECDSA-P256 signature verification failed")


def _check_x509_validity(cert: X509Certificate, now: int, skew: int, label: str) -> None:
    if now + skew < cert.not_before or now - skew > cert.not_after:
        raise AttestationVerificationError("E_DCAP_CERT_EXPIRED", f"{label} outside validity window")


def _verify_x509_crl(
    crl_bytes: bytes,
    issuer_cert: X509Certificate,
    *,
    now: int,
    clock_skew_sec: int,
    label: str,
) -> X509Crl:
    try:
        crl = parse_x509_crl(crl_bytes)
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_CRL_FORMAT", f"malformed {label}: {exc}") from exc
    if issuer_cert.basic_constraints_ca is not True or issuer_cert.key_usage_crl_sign is not True:
        raise AttestationVerificationError("E_DCAP_CRL_SIG", f"{label} issuer certificate lacks CA/cRLSign")
    if crl.issuer_der != issuer_cert.subject_der:
        raise AttestationVerificationError("E_DCAP_CRL_SIG", f"{label} issuer DN mismatch")
    if issuer_cert.pubkey_raw64 is None:
        raise AttestationVerificationError("E_DCAP_CRL_SIG", f"{label} issuer lacks ECDSA-P256 public key")
    hash_alg = _sig_oid_to_hash_alg(crl.signature_algorithm_oid)
    if not p256_ecdsa_verify_der(crl.tbs_der, crl.signature_der, issuer_cert.pubkey_raw64, hash_alg=hash_alg):
        raise AttestationVerificationError("E_DCAP_CRL_SIG", f"{label} ECDSA-P256 signature invalid")
    if crl.next_update is None or crl.this_update >= crl.next_update:
        raise AttestationVerificationError("E_DCAP_CRL_EXPIRED", f"{label} missing valid nextUpdate")
    if now + clock_skew_sec < crl.this_update or now - clock_skew_sec > crl.next_update:
        raise AttestationVerificationError("E_DCAP_CRL_EXPIRED", f"{label} expired or not yet valid")
    return crl


def _extract_top_level_json_member_bytes(raw_text: str, target_key: str) -> bytes:
    """Extract the exact raw UTF-8 byte slice of a top-level JSON object member value."""
    n = len(raw_text)
    i = 0

    def _skip_ws(pos: int) -> int:
        while pos < n and raw_text[pos] in " \t\r\n":
            pos += 1
        return pos

    def _scan_string(pos: int) -> tuple[str, int]:
        if pos >= n or raw_text[pos] != '"':
            raise ValueError("expected JSON string")
        start = pos
        pos += 1
        while pos < n:
            ch = raw_text[pos]
            if ch == "\\":
                pos += 2
            elif ch == '"':
                pos += 1
                return json.loads(raw_text[start:pos]), pos
            else:
                pos += 1
        raise ValueError("unterminated JSON string")

    def _scan_value(pos: int) -> int:
        pos = _skip_ws(pos)
        if pos >= n:
            raise ValueError("truncated JSON value")
        ch = raw_text[pos]
        if ch == '"':
            _, pos = _scan_string(pos)
            return pos
        if ch in "{[":
            stack = [ch]
            pos += 1
            while pos < n and stack:
                c = raw_text[pos]
                if c == '"':
                    _, pos = _scan_string(pos)
                    continue
                if c in "{[":
                    stack.append(c)
                elif c == "}":
                    if stack[-1] != "{":
                        raise ValueError("mismatched JSON brace")
                    stack.pop()
                elif c == "]":
                    if stack[-1] != "[":
                        raise ValueError("mismatched JSON bracket")
                    stack.pop()
                pos += 1
            if stack:
                raise ValueError("unterminated JSON container")
            return pos
        while pos < n and raw_text[pos] not in ",}] \t\r\n":
            pos += 1
        return pos

    i = _skip_ws(i)
    if i >= n or raw_text[i] != "{":
        raise ValueError("expected top-level JSON object")
    i += 1
    while True:
        i = _skip_ws(i)
        if i >= n:
            raise ValueError("unterminated top-level JSON object")
        if raw_text[i] == "}":
            break
        key, i = _scan_string(i)
        i = _skip_ws(i)
        if i >= n or raw_text[i] != ":":
            raise ValueError("expected ':' after JSON object key")
        i = _skip_ws(i + 1)
        val_start = i
        val_end = _scan_value(i)
        if key == target_key:
            return raw_text[val_start:val_end].encode("utf-8")
        i = _skip_ws(val_end)
        if i < n and raw_text[i] == ",":
            i += 1
        elif i < n and raw_text[i] == "}":
            break
        else:
            raise ValueError("expected ',' or '}' in top-level JSON object")
    raise ValueError(f"top-level JSON member {target_key!r} not found")


def _parse_and_verify_signed_pcs_json(
    raw_doc: bytes | str | dict[str, Any],
    *,
    member_key: str,
    tcb_signing_cert: X509Certificate,
    sig_error_code: str,
    format_error_code: str,
) -> dict[str, Any]:
    """Parse and verify ECDSA-P256-SHA256 signature on an offline Intel PCS JSON document."""
    try:
        if isinstance(raw_doc, (bytes, bytearray)):
            raw_bytes = bytes(raw_doc)
            obj = _json_object(raw_bytes)
            signed_payload = _extract_top_level_json_member_bytes(raw_bytes.decode("utf-8"), member_key)
        elif isinstance(raw_doc, str):
            raw_bytes = raw_doc.encode("utf-8")
            obj = _json_object(raw_bytes)
            signed_payload = _extract_top_level_json_member_bytes(raw_doc, member_key)
        elif isinstance(raw_doc, dict):
            obj = raw_doc
            inner = obj.get(member_key)
            if not isinstance(inner, dict):
                raise ValueError(f"missing {member_key} object")
            signed_payload = json.dumps(inner, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        else:
            raise ValueError("signed PCS collateral must be bytes, JSON string, or dict")
    except (ValueError, UnicodeDecodeError) as exc:
        raise AttestationVerificationError(format_error_code, f"malformed {member_key} JSON: {exc}") from exc

    body = obj.get(member_key)
    sig_hex = obj.get("signature")
    if not isinstance(body, dict):
        raise AttestationVerificationError(format_error_code, f"missing {member_key} object")
    if not isinstance(sig_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{128}", sig_hex):
        raise AttestationVerificationError(sig_error_code, f"malformed 64-byte ECDSA-P256 signature on {member_key}")
    if tcb_signing_cert.pubkey_raw64 is None:
        raise AttestationVerificationError("E_DCAP_TCB_SIGNING_CERT", "TCB signing cert lacks ECDSA-P256 public key")
    if not p256_ecdsa_verify_raw(signed_payload, bytes.fromhex(sig_hex), tcb_signing_cert.pubkey_raw64):
        raise AttestationVerificationError(sig_error_code, f"invalid ECDSA-P256 signature on {member_key}")
    return body


def _verify_tcb_signing_cert(
    cert_bytes: bytes | None,
    *,
    intel_root_ca: X509Certificate,
    root_crl: X509Crl | None,
    revoked_cert_serials: frozenset[int],
    now: int,
    clock_skew_sec: int,
) -> X509Certificate:
    if not cert_bytes:
        raise AttestationVerificationError("E_DCAP_TCB_SIGNING_CERT", "tcb_signing_cert_pem is required")
    try:
        certs = parse_x509_pem_chain(cert_bytes)
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_TCB_SIGNING_CERT", f"malformed TCB signing cert: {exc}") from exc
    if not (1 <= len(certs) <= 2):
        raise AttestationVerificationError("E_DCAP_TCB_SIGNING_CERT", "expected TCB signing leaf cert (optionally with root)")
    tcb_cert = certs[0]
    if len(certs) == 2 and certs[1].raw_der != intel_root_ca.raw_der:
        raise AttestationVerificationError("E_DCAP_TCB_SIGNING_CERT", "TCB signing cert chain root does not match pinned Root CA")
    _check_x509_validity(tcb_cert, now, clock_skew_sec, "TCB signing certificate")
    if tcb_cert.basic_constraints_ca is True:
        raise AttestationVerificationError("E_DCAP_TCB_SIGNING_CERT", "TCB signing certificate must not be a CA")
    if tcb_cert.key_usage_digital_signature is False:
        raise AttestationVerificationError("E_DCAP_TCB_SIGNING_CERT", "TCB signing certificate lacks digitalSignature")
    if tcb_cert.serial_number in revoked_cert_serials or (
        root_crl is not None and tcb_cert.serial_number in root_crl.revoked_serials
    ):
        raise AttestationVerificationError("E_DCAP_CERT_REVOKED", "TCB signing certificate is revoked")
    _verify_x509_p256_cert_signature(tcb_cert, intel_root_ca, "TCB signing certificate")
    return tcb_cert


def _verify_pck_cert_chain(
    pck_chain_pem: bytes,
    *,
    intel_root_ca_pem: bytes,
    now: int,
    clock_skew_sec: int,
) -> tuple[X509Certificate, X509Certificate, X509Certificate]:
    """Verify PCK Leaf -> PCK Intermediate CA -> pinned Intel SGX/TDX Root CA offline."""
    if not isinstance(intel_root_ca_pem, (bytes, bytearray)) or not intel_root_ca_pem:
        raise AttestationVerificationError("E_DCAP_PKI_ROOT", "pinned intel_root_ca_pem is required")
    try:
        root_certs = parse_x509_pem_chain(intel_root_ca_pem)
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_PKI_ROOT", f"malformed pinned Intel Root CA: {exc}") from exc
    if len(root_certs) != 1:
        raise AttestationVerificationError("E_DCAP_PKI_ROOT", "expected exactly one pinned Intel Root CA certificate")
    root_ca = root_certs[0]
    _check_x509_validity(root_ca, now, clock_skew_sec, "pinned Intel Root CA")
    if root_ca.basic_constraints_ca is not True or root_ca.key_usage_key_cert_sign is not True:
        raise AttestationVerificationError("E_DCAP_PKI_ROOT", "pinned Intel Root CA lacks CA BasicConstraints or keyCertSign")
    _verify_x509_p256_cert_signature(root_ca, root_ca, "pinned Intel Root CA self-signature")

    try:
        chain = parse_x509_pem_chain(pck_chain_pem)
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_PKI_CHAIN", f"malformed PCK certificate chain: {exc}") from exc
    if not (2 <= len(chain) <= 5):
        raise AttestationVerificationError("E_DCAP_PKI_CHAIN", "PCK cert chain must contain leaf and CA certificates (2..5 certs)")

    if chain[-1].raw_der != root_ca.raw_der:
        # Reject an embedded self-signed rogue root CA that does not match our pinned trust anchor.
        if chain[-1].issuer_der == chain[-1].subject_der:
            raise AttestationVerificationError("E_DCAP_PKI_ROOT", "PCK cert chain terminates at untrusted root CA")
        chain.append(root_ca)
    if len(chain) != 3:
        raise AttestationVerificationError(
            "E_DCAP_PKI_CHAIN", "PCK cert chain must consist of leaf, PCK intermediate CA, and pinned root CA"
        )
    seen_ders = [c.raw_der for c in chain]
    if len(set(seen_ders)) != len(seen_ders):
        raise AttestationVerificationError("E_DCAP_PKI_CHAIN", "duplicate certificate in PCK chain")

    for idx, cert in enumerate(chain):
        _check_x509_validity(cert, now, clock_skew_sec, f"PCK chain cert[{idx}]")
        if idx == 0:
            if cert.basic_constraints_ca is True:
                raise AttestationVerificationError("E_DCAP_PKI_CHAIN", "PCK leaf certificate must not be a CA")
            if cert.key_usage_digital_signature is False:
                raise AttestationVerificationError("E_DCAP_PKI_CHAIN", "PCK leaf certificate lacks digitalSignature")
            if cert.pubkey_raw64 is None:
                raise AttestationVerificationError("E_DCAP_PKI_CHAIN", "PCK leaf certificate lacks ECDSA-P256 public key")
            if cert.sgx_pck_ext is None:
                raise AttestationVerificationError("E_DCAP_PCK_EXT", "PCK leaf certificate missing Intel SGX PCK extension")
        else:
            if cert.basic_constraints_ca is not True:
                raise AttestationVerificationError("E_DCAP_PKI_CHAIN", f"PCK issuer cert[{idx}] lacks CA BasicConstraints")
            if cert.basic_constraints_path_len is not None and (idx - 1) > cert.basic_constraints_path_len:
                raise AttestationVerificationError("E_DCAP_PKI_CHAIN", f"PCK issuer cert[{idx}] pathLenConstraint violated")
            if cert.key_usage_key_cert_sign is not True:
                raise AttestationVerificationError("E_DCAP_PKI_CHAIN", f"PCK issuer cert[{idx}] lacks mandatory keyCertSign")

    for idx in range(len(chain) - 1):
        _verify_x509_p256_cert_signature(chain[idx], chain[idx + 1], f"PCK chain cert[{idx}]")
    if chain[-1].raw_der != root_ca.raw_der:
        raise AttestationVerificationError("E_DCAP_PKI_ROOT", "PCK chain does not terminate at pinned Intel Root CA")
    return chain[0], chain[1], root_ca


def _verify_tcb_info_v3(
    tcb_info_doc: bytes | str | dict[str, Any],
    *,
    tcb_signing_cert: X509Certificate,
    pck_ext: SgxPckExtensions,
    quote: TdxQuoteV4,
    policy: TdxDcapPolicy,
    now: int,
    clock_skew_sec: int,
) -> tuple[str, str | None, int | None]:
    tcb_info = _parse_and_verify_signed_pcs_json(
        tcb_info_doc,
        member_key="tcbInfo",
        tcb_signing_cert=tcb_signing_cert,
        sig_error_code="E_DCAP_TCB_SIG",
        format_error_code="E_DCAP_TCB_FORMAT",
    )
    if tcb_info.get("id") != "TDX" or tcb_info.get("version") != 3:
        raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "TCB Info must have id='TDX' and version=3")
    try:
        issue_ts = _parse_iso8601_utc(tcb_info.get("issueDate"))
        next_ts = _parse_iso8601_utc(tcb_info.get("nextUpdate"))
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_TCB_EXPIRED", f"invalid TCB Info timestamps: {exc}") from exc
    if issue_ts >= next_ts:
        raise AttestationVerificationError("E_DCAP_TCB_EXPIRED", "TCB Info nextUpdate must follow issueDate")
    if now + clock_skew_sec < issue_ts or now - clock_skew_sec > next_ts:
        raise AttestationVerificationError("E_DCAP_TCB_EXPIRED", "TCB Info collateral is expired or not yet valid")

    fmspc = tcb_info.get("fmspc")
    pce_id = tcb_info.get("pceId")
    if not isinstance(fmspc, str) or not _HEX6_RE.fullmatch(fmspc):
        raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "malformed TCB Info fmspc")
    if not isinstance(pce_id, str) or not _HEX2_RE.fullmatch(pce_id):
        raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "malformed TCB Info pceId")
    if not hmac.compare_digest(fmspc.lower(), pck_ext.fmspc.hex()):
        raise AttestationVerificationError("E_DCAP_TCB_FMSPC_MISMATCH", "TCB Info FMSPC does not match PCK certificate")
    if not hmac.compare_digest(pce_id.lower(), pck_ext.pce_id.hex()):
        raise AttestationVerificationError("E_DCAP_TCB_FMSPC_MISMATCH", "TCB Info PCEID does not match PCK certificate")

    td_body = quote.report_body
    seam_attr_bytes = td_body.seamattributes.to_bytes(8, "little")

    tdx_mod = tcb_info.get("tdxModule")
    if tdx_mod is not None:
        if not isinstance(tdx_mod, dict):
            raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "tdxModule must be an object")
        mod_mrsigner = tdx_mod.get("mrsigner")
        mod_attr = tdx_mod.get("attributes")
        mod_mask = tdx_mod.get("attributesMask")
        if (
            not isinstance(mod_mrsigner, str) or not _HEX48_RE.fullmatch(mod_mrsigner)
            or not isinstance(mod_attr, str) or not _HEX8_RE.fullmatch(mod_attr)
            or not isinstance(mod_mask, str) or not _HEX8_RE.fullmatch(mod_mask)
        ):
            raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "malformed tdxModule fields in TCB Info")
        if not hmac.compare_digest(mod_mrsigner.lower(), td_body.mrsignerseam.hex()):
            raise AttestationVerificationError("E_DCAP_TDX_MODULE", "TD Report mrsignerseam mismatch with TCB Info tdxModule")
        exp_attr = bytes.fromhex(mod_attr)
        mask_bytes = bytes.fromhex(mod_mask)
        if any((seam_attr_bytes[i] & mask_bytes[i]) != exp_attr[i] for i in range(8)):
            raise AttestationVerificationError("E_DCAP_TDX_MODULE", "TD Report seamattributes mismatch with TCB Info tdxModule")

    tdx_mod_ids = tcb_info.get("tdxModuleIdentities")
    if tdx_mod_ids is not None:
        if not isinstance(tdx_mod_ids, list):
            raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "tdxModuleIdentities must be a list")
        mod_version = td_body.tee_tcb_svn[1]
        if mod_version > 0:
            want_id = f"TDX_{mod_version:02X}"
            matched_mod = next(
                (m for m in tdx_mod_ids if isinstance(m, dict) and str(m.get("id", "")).upper() == want_id),
                None,
            )
            if matched_mod is None:
                raise AttestationVerificationError("E_DCAP_TDX_MODULE", f"missing tdxModuleIdentity {want_id}")
            m_mrs = matched_mod.get("mrsigner")
            m_attr = matched_mod.get("attributes")
            m_mask = matched_mod.get("attributesMask")
            if (
                not isinstance(m_mrs, str) or not _HEX48_RE.fullmatch(m_mrs)
                or not isinstance(m_attr, str) or not _HEX8_RE.fullmatch(m_attr)
                or not isinstance(m_mask, str) or not _HEX8_RE.fullmatch(m_mask)
            ):
                raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "malformed tdxModuleIdentity fields")
            if not hmac.compare_digest(m_mrs.lower(), td_body.mrsignerseam.hex()):
                raise AttestationVerificationError("E_DCAP_TDX_MODULE", "tdxModuleIdentity mrsigner mismatch")
            exp_m_attr = bytes.fromhex(m_attr)
            mask_m = bytes.fromhex(m_mask)
            if any((seam_attr_bytes[i] & mask_m[i]) != exp_m_attr[i] for i in range(8)):
                raise AttestationVerificationError("E_DCAP_TDX_MODULE", "tdxModuleIdentity seamattributes mismatch")
            mod_levels = matched_mod.get("tcbLevels")
            if not isinstance(mod_levels, list) or not mod_levels:
                raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "tdxModuleIdentity missing tcbLevels")
            mod_isvsvn = td_body.tee_tcb_svn[0]
            mod_status: str | None = None
            for ml in mod_levels:
                if not isinstance(ml, dict) or not isinstance(ml.get("tcb"), dict):
                    raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "malformed tdxModuleIdentity tcbLevel")
                lvl_svn = ml["tcb"].get("isvsvn")
                if type(lvl_svn) is not int or not (0 <= lvl_svn <= 255):
                    raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "malformed tdxModuleIdentity isvsvn")
                if mod_isvsvn >= lvl_svn:
                    st = ml.get("tcbStatus")
                    if not isinstance(st, str) or not st:
                        raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "missing tdxModuleIdentity tcbStatus")
                    mod_status = st
                    break
            if mod_status is None:
                raise AttestationVerificationError("E_DCAP_TCB_UNSUPPORTED", "TDX module ISVSVN below all supported levels")
            if mod_status == "Revoked":
                raise AttestationVerificationError("E_DCAP_TCB_REVOKED", "TDX module TCB level is Revoked")
            if mod_status not in policy.allowed_tcb_statuses:
                raise AttestationVerificationError(
                    "E_DCAP_TCB_STATUS", f"TDX module TCB status {mod_status!r} rejected by policy"
                )

    levels = tcb_info.get("tcbLevels")
    if not isinstance(levels, list) or not levels:
        raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "TCB Info must contain non-empty tcbLevels")

    matched_status: str | None = None
    matched_date: str | None = None
    for lvl in levels:
        if not isinstance(lvl, dict) or not isinstance(lvl.get("tcb"), dict):
            raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "malformed TCB level entry")
        tcb_obj = lvl["tcb"]
        sgx_list = tcb_obj.get("sgxtcbcomponents")
        tdx_list = tcb_obj.get("tdxtcbcomponents")
        lvl_pcesvn = tcb_obj.get("pcesvn")
        if (
            not isinstance(sgx_list, list) or len(sgx_list) != 16
            or not isinstance(tdx_list, list) or len(tdx_list) != 16
            or type(lvl_pcesvn) is not int or not (0 <= lvl_pcesvn <= 65535)
        ):
            raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "malformed sgxtcbcomponents/tdxtcbcomponents/pcesvn")
        sgx_svns: list[int] = []
        tdx_svns: list[int] = []
        for comp in sgx_list:
            svn = comp.get("svn") if isinstance(comp, dict) else None
            if type(svn) is not int or not (0 <= svn <= 255):
                raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "invalid sgxtcbcomponent svn")
            sgx_svns.append(svn)
        for comp in tdx_list:
            svn = comp.get("svn") if isinstance(comp, dict) else None
            if type(svn) is not int or not (0 <= svn <= 255):
                raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "invalid tdxtcbcomponent svn")
            tdx_svns.append(svn)
        if (
            all(pck_ext.sgx_tcb_components[i] >= sgx_svns[i] for i in range(16))
            and pck_ext.pce_svn >= lvl_pcesvn
            and all(td_body.tee_tcb_svn[i] >= tdx_svns[i] for i in range(16))
        ):
            st = lvl.get("tcbStatus")
            if not isinstance(st, str) or not st:
                raise AttestationVerificationError("E_DCAP_TCB_FORMAT", "missing tcbStatus in matched TCB level")
            matched_status = st
            matched_date = lvl.get("tcbDate") if isinstance(lvl.get("tcbDate"), str) else None
            break

    if matched_status is None:
        raise AttestationVerificationError("E_DCAP_TCB_UNSUPPORTED", "platform TCB SVNs do not meet any supported TCB level")
    if matched_status == "Revoked":
        raise AttestationVerificationError("E_DCAP_TCB_REVOKED", "platform TCB level is Revoked")
    if matched_status not in policy.allowed_tcb_statuses:
        raise AttestationVerificationError(
            "E_DCAP_TCB_STATUS", f"platform TCB status {matched_status!r} rejected by policy"
        )
    eval_num = tcb_info.get("tcbEvaluationDataNumber")
    return matched_status, matched_date, eval_num if type(eval_num) is int else None


def _verify_qe_identity_v2(
    qe_identity_doc: bytes | str | dict[str, Any],
    *,
    tcb_signing_cert: X509Certificate,
    quote: TdxQuoteV4,
    policy: TdxDcapPolicy,
    now: int,
    clock_skew_sec: int,
) -> str:
    qe_id = _parse_and_verify_signed_pcs_json(
        qe_identity_doc,
        member_key="enclaveIdentity",
        tcb_signing_cert=tcb_signing_cert,
        sig_error_code="E_DCAP_QE_IDENTITY_SIG",
        format_error_code="E_DCAP_QE_IDENTITY_FORMAT",
    )
    if qe_id.get("id") != "TD_QE" or qe_id.get("version") != 2:
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_FORMAT", "QE Identity must have id='TD_QE' and version=2")
    try:
        issue_ts = _parse_iso8601_utc(qe_id.get("issueDate"))
        next_ts = _parse_iso8601_utc(qe_id.get("nextUpdate"))
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_EXPIRED", f"invalid QE Identity timestamps: {exc}") from exc
    if issue_ts >= next_ts:
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_EXPIRED", "QE Identity nextUpdate must follow issueDate")
    if now + clock_skew_sec < issue_ts or now - clock_skew_sec > next_ts:
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_EXPIRED", "QE Identity collateral expired or not yet valid")

    mrsigner = qe_id.get("mrsigner")
    isvprodid = qe_id.get("isvprodid")
    misc = qe_id.get("miscselect")
    misc_mask = qe_id.get("miscselectMask")
    attrs = qe_id.get("attributes")
    attrs_mask = qe_id.get("attributesMask")
    if (
        not isinstance(mrsigner, str) or not _HEX32_RE.fullmatch(mrsigner)
        or type(isvprodid) is not int or not (0 <= isvprodid <= 65535)
        or not isinstance(misc, str) or not _HEX4_RE.fullmatch(misc)
        or not isinstance(misc_mask, str) or not _HEX4_RE.fullmatch(misc_mask)
        or not isinstance(attrs, str) or not _HEX16_RE.fullmatch(attrs)
        or not isinstance(attrs_mask, str) or not _HEX16_RE.fullmatch(attrs_mask)
    ):
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_FORMAT", "malformed QE Identity fields")

    qe_rep = quote.signature_data.qe_report_body
    if not hmac.compare_digest(mrsigner.lower(), qe_rep.mrsigner.hex()):
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_MISMATCH", "QE Report mrsigner mismatch")
    if qe_rep.isv_prod_id != isvprodid:
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_MISMATCH", "QE Report isv_prod_id mismatch")
    misc_exp = int.from_bytes(bytes.fromhex(misc), "little")
    misc_m = int.from_bytes(bytes.fromhex(misc_mask), "little")
    if (qe_rep.miscselect & misc_m) != misc_exp:
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_MISMATCH", "QE Report miscselect mismatch")
    attr_exp = bytes.fromhex(attrs)
    attr_m = bytes.fromhex(attrs_mask)
    if any((qe_rep.attributes[i] & attr_m[i]) != attr_exp[i] for i in range(16)):
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_MISMATCH", "QE Report attributes mismatch")

    levels = qe_id.get("tcbLevels")
    if not isinstance(levels, list) or not levels:
        raise AttestationVerificationError("E_DCAP_QE_IDENTITY_FORMAT", "QE Identity missing tcbLevels")
    matched: str | None = None
    for lvl in levels:
        if not isinstance(lvl, dict) or not isinstance(lvl.get("tcb"), dict):
            raise AttestationVerificationError("E_DCAP_QE_IDENTITY_FORMAT", "malformed QE Identity tcbLevel")
        lvl_svn = lvl["tcb"].get("isvsvn")
        if type(lvl_svn) is not int or not (0 <= lvl_svn <= 65535):
            raise AttestationVerificationError("E_DCAP_QE_IDENTITY_FORMAT", "malformed QE Identity isvsvn")
        if qe_rep.isv_svn >= lvl_svn:
            st = lvl.get("tcbStatus")
            if not isinstance(st, str) or not st:
                raise AttestationVerificationError("E_DCAP_QE_IDENTITY_FORMAT", "missing QE Identity tcbStatus")
            matched = st
            break
    if matched is None:
        raise AttestationVerificationError("E_DCAP_QE_TCB_STATUS", "QE ISVSVN below all supported levels")
    if matched == "Revoked":
        raise AttestationVerificationError("E_DCAP_QE_REVOKED", "QE Identity TCB level is Revoked")
    if matched not in policy.allowed_qe_tcb_statuses:
        raise AttestationVerificationError(
            "E_DCAP_QE_TCB_STATUS", f"QE Identity TCB status {matched!r} rejected by policy"
        )
    return matched


def _norm_hex48(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _HEX48_RE.fullmatch(value):
        raise AttestationVerificationError("E_DCAP_POLICY", f"{name} must be a 96-char hex SHA-384 digest")
    return value.lower()


def verify_tdx_dcap_quote(
    quote: bytes | bytearray | str | None,
    *,
    collateral: TdxDcapCollateral,
    policy: TdxDcapPolicy,
    caller_nonce: bytes | str,
    peer_pubkey: bytes | str,
    ephemeral_pubkey: bytes | str | None = None,
    pq_hybrid_pubkey: bytes | str | None = None,
    now_ts: int | None = None,
    clock_skew_sec: int = 60,
    allow_v1_binding: bool = False,
) -> TdxDcapVerificationResult:
    """Offline, zero-third-party-dep, fail-closed Intel TDX DCAP Quote v4 & PCK verifier.

    Performs ZERO network calls. Verifies:
      1. TDX Quote v4 header (version=4, att_key_type=2 ECDSA-P256, tee_type=0x81, Intel QE vendor ID)
      2. PCK X.509 certificate chain -> pinned offline Intel SGX/TDX Root CA (pure stdlib DER + ECDSA-P256)
      3. Offline X.509 CRL & policy revocation checks (Root CA CRL, PCK CA CRL, serial/FMSPC denylists)
      4. ECDSA-P256 hardware signature chain: PCK leaf -> QE Report -> Attestation Key -> TD Quote
      5. Offline signed Intel TDX TCB Info v3 & optional TD_QE Enclave Identity v2 freshness & policy
      6. TD Report security attributes (DEBUG=0, SEAMATTRIBUTES=0), MRTD, RTMR0-3, and reportdata binding
         to `SHA-256("valun-tee-bind/2:" || ...)` (or `valun-tee-bind/3:` when PQ hybrid key is supplied).
    """
    if quote is None or quote == b"" or quote == "":
        raise AttestationVerificationError("E_DCAP_MISSING", "Intel TDX DCAP v4 quote is missing")
    if not isinstance(collateral, TdxDcapCollateral):
        raise AttestationVerificationError("E_DCAP_POLICY", "collateral must be a TdxDcapCollateral instance")
    if not isinstance(policy, TdxDcapPolicy):
        raise AttestationVerificationError("E_DCAP_POLICY", "policy must be a TdxDcapPolicy instance")
    if policy.reportdata_encoding not in ("any", "raw", "ascii_hex"):
        raise AttestationVerificationError("E_DCAP_POLICY", "reportdata_encoding must be 'any', 'raw', or 'ascii_hex'")
    if now_ts is not None and not _numeric(now_ts):
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    if not _numeric(clock_skew_sec) or clock_skew_sec < 0:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    now = int(time.time()) if now_ts is None else int(now_ts)

    # 1. Validate caller challenge & key binding inputs (valun-tee-bind/2 or /3).
    try:
        nonce_bytes = _nonce_bytes(caller_nonce)
        peer_bytes = _peer_bytes(peer_pubkey)
        if pq_hybrid_pubkey is not None:
            if ephemeral_pubkey is None:
                raise AttestationVerificationError(
                    "E_DCAP_BINDING", "pq_hybrid_pubkey binding (valun-tee-bind/3) requires ephemeral_pubkey"
                )
            eph_bytes = _peer_bytes(ephemeral_pubkey)
            if hmac.compare_digest(eph_bytes, peer_bytes):
                raise AttestationVerificationError(
                    "E_EPHEMERAL_REUSE", "ephemeral RAM-only pubkey must be distinct from persistent bank peer_pubkey"
                )
            pq_bytes = _pq_hybrid_pubkey_bytes(pq_hybrid_pubkey)
            binding_hash = compute_pq_binding_hash(nonce_bytes, peer_bytes, eph_bytes, pq_bytes)
            binding_version = 3
        elif ephemeral_pubkey is not None:
            eph_bytes = _peer_bytes(ephemeral_pubkey)
            if hmac.compare_digest(eph_bytes, peer_bytes):
                raise AttestationVerificationError(
                    "E_EPHEMERAL_REUSE", "ephemeral RAM-only pubkey must be distinct from persistent bank peer_pubkey"
                )
            binding_hash = compute_ephemeral_binding_hash(nonce_bytes, peer_bytes, eph_bytes)
            binding_version = 2
        elif allow_v1_binding:
            binding_hash = compute_binding_hash(nonce_bytes, peer_bytes)
            binding_version = 1
        else:
            raise AttestationVerificationError(
                "E_DCAP_BINDING", "ephemeral_pubkey is required for valun-tee-bind/2 DCAP reportdata binding"
            )
    except AttestationVerificationError:
        raise
    except ValueError as exc:
        raise AttestationVerificationError("E_BINDING_INPUT", str(exc)) from exc

    # 2. Validate Quote v4 header BEFORE full TD10 body parse so wrong version/TEE type fails with exact code.
    try:
        raw_quote = decode_tdx_quote_bytes(quote)
        header = parse_tdx_quote_header(raw_quote)
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_QUOTE_FORMAT", str(exc)) from exc
    if header.version != TDX_QUOTE_VERSION:
        raise AttestationVerificationError(
            "E_DCAP_QUOTE_VERSION", f"expected Intel TDX Quote v4 (got version={header.version})"
        )
    if header.tee_type != TDX_TEE_TYPE:
        raise AttestationVerificationError(
            "E_DCAP_TEE_TYPE", f"expected Intel TDX tee_type=0x{TDX_TEE_TYPE:08x} (got 0x{header.tee_type:08x})"
        )
    if header.attestation_key_type != TDX_ATTESTATION_KEY_TYPE_ECDSA_P256:
        raise AttestationVerificationError(
            "E_DCAP_KEY_TYPE",
            f"expected ECDSA-P256 attestation_key_type=2 (got {header.attestation_key_type})",
        )
    if not hmac.compare_digest(header.qe_vendor_id, INTEL_QE_VENDOR_ID):
        raise AttestationVerificationError("E_DCAP_QE_VENDOR", "unexpected QE Vendor ID (Intel QE required)")

    try:
        parsed = parse_tdx_quote_v4(raw_quote)
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_QUOTE_FORMAT", str(exc)) from exc
    sig_data = parsed.signature_data
    if sig_data.qe_cert_data_type != TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA:
        raise AttestationVerificationError(
            "E_DCAP_CERT_DATA", f"expected QE Report certification data type 6 (got {sig_data.qe_cert_data_type})"
        )
    if sig_data.pck_cert_data_type != TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN:
        raise AttestationVerificationError(
            "E_DCAP_CERT_DATA", f"expected PCK Cert Chain certification data type 5 (got {sig_data.pck_cert_data_type})"
        )

    # 3. Verify PCK X.509 certificate chain against pinned offline Intel Root CA.
    pck_leaf, pck_inter, intel_root_ca = _verify_pck_cert_chain(
        sig_data.pck_cert_chain_pem,
        intel_root_ca_pem=collateral.intel_root_ca_pem,
        now=now,
        clock_skew_sec=clock_skew_sec,
    )
    assert pck_leaf.sgx_pck_ext is not None and pck_leaf.pubkey_raw64 is not None
    pck_ext = pck_leaf.sgx_pck_ext

    # 4. Verify offline CRLs and policy serial/FMSPC revocation checks.
    for cert_label, cert in (("PCK leaf", pck_leaf), ("PCK intermediate CA", pck_inter), ("Intel Root CA", intel_root_ca)):
        if cert.serial_number in policy.revoked_cert_serials:
            raise AttestationVerificationError("E_DCAP_CERT_REVOKED", f"{cert_label} serial is revoked by policy")
    revoked_fmspcs_norm = {f.lower() for f in policy.revoked_fmspcs}
    if pck_ext.fmspc.hex() in revoked_fmspcs_norm:
        raise AttestationVerificationError("E_DCAP_TCB_REVOKED", f"FMSPC {pck_ext.fmspc.hex()} is revoked by policy")

    root_crl: X509Crl | None = None
    pck_crl: X509Crl | None = None
    crls_verified = False
    if policy.require_crls or collateral.root_ca_crl_pem is not None:
        if collateral.root_ca_crl_pem is None:
            raise AttestationVerificationError("E_DCAP_CRL_MISSING", "Intel Root CA CRL is required by policy")
        root_crl = _verify_x509_crl(
            collateral.root_ca_crl_pem, intel_root_ca, now=now, clock_skew_sec=clock_skew_sec, label="Intel Root CA CRL"
        )
        if pck_inter.serial_number in root_crl.revoked_serials:
            raise AttestationVerificationError("E_DCAP_CERT_REVOKED", "PCK intermediate CA certificate is revoked")
    if policy.require_crls or collateral.pck_crl_pem is not None:
        if collateral.pck_crl_pem is None:
            raise AttestationVerificationError("E_DCAP_CRL_MISSING", "PCK CA CRL is required by policy")
        pck_crl = _verify_x509_crl(
            collateral.pck_crl_pem, pck_inter, now=now, clock_skew_sec=clock_skew_sec, label="PCK CA CRL"
        )
        if pck_leaf.serial_number in pck_crl.revoked_serials:
            raise AttestationVerificationError("E_DCAP_CERT_REVOKED", "PCK leaf certificate is revoked")
    if root_crl is not None and pck_crl is not None:
        crls_verified = True

    # 5. Verify ECDSA-P256 attestation signature chain:
    #    PCK Leaf -> QE Report -> SHA-256(att_pubkey || qe_auth_data) -> Quote Signature over Header || TD Report.
    if not p256_ecdsa_verify_raw(sig_data.qe_report_body.raw_bytes, sig_data.qe_report_signature, pck_leaf.pubkey_raw64):
        raise AttestationVerificationError("E_DCAP_QE_SIG", "QE Report ECDSA-P256 signature verification failed")
    expected_qe_rd = hashlib.sha256(sig_data.attestation_public_key + sig_data.qe_auth_data).digest()
    if not (
        hmac.compare_digest(sig_data.qe_report_body.report_data[:32], expected_qe_rd)
        and hmac.compare_digest(sig_data.qe_report_body.report_data[32:64], b"\x00" * 32)
    ):
        raise AttestationVerificationError("E_DCAP_QE_REPORTDATA", "QE Report report_data does not bind attestation key")
    try:
        p256_decode_raw_pubkey(sig_data.attestation_public_key)
    except ValueError as exc:
        raise AttestationVerificationError("E_DCAP_QUOTE_SIG", f"invalid ECDSA-P256 attestation key: {exc}") from exc
    if not p256_ecdsa_verify_raw(parsed.signed_quote_bytes, sig_data.quote_signature, sig_data.attestation_public_key):
        raise AttestationVerificationError("E_DCAP_QUOTE_SIG", "TDX Quote v4 ECDSA-P256 signature verification failed")

    # 6. Verify offline signed TCB Info v3 and optional QE Identity v2 collateral.
    need_tcb_cert = (
        policy.require_tcb_info
        or policy.require_qe_identity
        or collateral.tcb_info_json is not None
        or collateral.qe_identity_json is not None
    )
    tcb_signing_cert: X509Certificate | None = None
    if need_tcb_cert:
        tcb_signing_cert = _verify_tcb_signing_cert(
            collateral.tcb_signing_cert_pem,
            intel_root_ca=intel_root_ca,
            root_crl=root_crl,
            revoked_cert_serials=policy.revoked_cert_serials,
            now=now,
            clock_skew_sec=clock_skew_sec,
        )

    tcb_status: str | None = None
    tcb_date: str | None = None
    tcb_eval_num: int | None = None
    if policy.require_tcb_info or collateral.tcb_info_json is not None:
        if collateral.tcb_info_json is None:
            raise AttestationVerificationError("E_DCAP_TCB_MISSING", "TCB Info v3 collateral is required by policy")
        assert tcb_signing_cert is not None
        tcb_status, tcb_date, tcb_eval_num = _verify_tcb_info_v3(
            collateral.tcb_info_json,
            tcb_signing_cert=tcb_signing_cert,
            pck_ext=pck_ext,
            quote=parsed,
            policy=policy,
            now=now,
            clock_skew_sec=clock_skew_sec,
        )

    qe_tcb_status: str | None = None
    if policy.require_qe_identity or collateral.qe_identity_json is not None:
        if collateral.qe_identity_json is None:
            raise AttestationVerificationError("E_DCAP_QE_IDENTITY_MISSING", "QE Identity v2 collateral is required by policy")
        assert tcb_signing_cert is not None
        qe_tcb_status = _verify_qe_identity_v2(
            collateral.qe_identity_json,
            tcb_signing_cert=tcb_signing_cert,
            quote=parsed,
            policy=policy,
            now=now,
            clock_skew_sec=clock_skew_sec,
        )

    # 7. Verify TD Report security attributes, MRTD, RTMR0-3, and reportdata binding.
    td_body = parsed.report_body
    if td_body.is_debug and not policy.allow_debug_td:
        raise AttestationVerificationError("E_DCAP_TD_DEBUG", "TDX guest DEBUG attribute bit is set")
    if td_body.seamattributes != 0:
        raise AttestationVerificationError("E_DCAP_TD_ATTRIBUTES", "unexpected non-zero TDX SEAMATTRIBUTES")

    if not policy.allow_unpinned_measurements:
        if policy.expected_mrtd is None:
            raise AttestationVerificationError("E_DCAP_POLICY", "expected_mrtd is required unless allow_unpinned_measurements=True")
        if policy.require_rtmrs and any(
            getattr(policy, f"expected_rtmr{i}") is None for i in range(4)
        ):
            raise AttestationVerificationError(
                "E_DCAP_POLICY", "expected_rtmr0..3 are required unless require_rtmrs=False or allow_unpinned_measurements=True"
            )

    if policy.expected_mrtd is not None:
        exp_mrtd = _norm_hex48(policy.expected_mrtd, "expected_mrtd")
        if not hmac.compare_digest(td_body.mrtd.hex(), exp_mrtd):
            raise AttestationVerificationError("E_DCAP_MRTD_MISMATCH", "TD Report MRTD does not match pinned policy")

    for idx, actual_rtmr in enumerate((td_body.rtmr0, td_body.rtmr1, td_body.rtmr2, td_body.rtmr3)):
        exp_rtmr_raw = getattr(policy, f"expected_rtmr{idx}")
        if exp_rtmr_raw is not None:
            exp_rtmr = _norm_hex48(exp_rtmr_raw, f"expected_rtmr{idx}")
            if not hmac.compare_digest(actual_rtmr.hex(), exp_rtmr):
                raise AttestationVerificationError("E_DCAP_RTMR_MISMATCH", f"TD Report RTMR{idx} does not match pinned policy")

    for field_name in ("mrseam", "mrsignerseam", "mrconfigid", "mrowner", "mrownerconfig"):
        exp_val = getattr(policy, f"expected_{field_name}")
        if exp_val is not None:
            exp_norm = _norm_hex48(exp_val, f"expected_{field_name}")
            actual_val = getattr(td_body, field_name).hex()
            if not hmac.compare_digest(actual_val, exp_norm):
                raise AttestationVerificationError(
                    "E_DCAP_MEASUREMENT_MISMATCH", f"TD Report {field_name} does not match pinned policy"
                )

    expected_raw64 = bytes.fromhex(binding_hash) + (b"\x00" * 32)
    expected_hex64 = binding_hash.encode("ascii")
    if policy.reportdata_encoding == "raw":
        rd_ok = hmac.compare_digest(td_body.reportdata, expected_raw64)
    elif policy.reportdata_encoding == "ascii_hex":
        rd_ok = hmac.compare_digest(td_body.reportdata, expected_hex64)
    else:
        rd_ok = hmac.compare_digest(td_body.reportdata, expected_raw64) or hmac.compare_digest(
            td_body.reportdata, expected_hex64
        )
    if not rd_ok:
        raise AttestationVerificationError(
            "E_DCAP_REPORTDATA",
            f"TD Report reportdata does not match valun-tee-bind/{binding_version} binding digest",
        )

    return TdxDcapVerificationResult(
        quote_version=parsed.header.version,
        tee_type=parsed.header.tee_type,
        attestation_key_type=parsed.header.attestation_key_type,
        qe_vendor_id_hex=parsed.header.qe_vendor_id.hex(),
        mrtd_hex=td_body.mrtd.hex(),
        rtmr0_hex=td_body.rtmr0.hex(),
        rtmr1_hex=td_body.rtmr1.hex(),
        rtmr2_hex=td_body.rtmr2.hex(),
        rtmr3_hex=td_body.rtmr3.hex(),
        mrseam_hex=td_body.mrseam.hex(),
        mrsignerseam_hex=td_body.mrsignerseam.hex(),
        tdattributes=td_body.tdattributes,
        tee_tcb_svn_hex=td_body.tee_tcb_svn.hex(),
        reportdata_hex=td_body.reportdata.hex(),
        binding_hash=binding_hash,
        binding_version=binding_version,
        fmspc_hex=pck_ext.fmspc.hex(),
        pce_id_hex=pck_ext.pce_id.hex(),
        pce_svn=pck_ext.pce_svn,
        cpusvn_hex=pck_ext.cpusvn.hex(),
        pck_leaf_sha256=pck_leaf.sha256_hex,
        pck_leaf_serial=pck_leaf.serial_number,
        pck_chain_verified=True,
        crls_verified=crls_verified,
        tcb_status=tcb_status,
        tcb_date=tcb_date,
        tcb_evaluation_data_number=tcb_eval_num,
        qe_tcb_status=qe_tcb_status,
        qe_isv_svn=sig_data.qe_report_body.isv_svn,
        verified_at=now,
    )


def _secp_point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow((2 * y1) % _SECP_P, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP_P, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _secp_point_mul(k: int, p: tuple[int, int] | None = _SECP_G) -> tuple[int, int] | None:
    k = k % _SECP_N
    if k == 0 or p is None:
        return None
    res = None
    addend = p
    while k:
        if k & 1:
            res = _secp_point_add(res, addend)
        addend = _secp_point_add(addend, addend)
        k >>= 1
    return res


def _secp_decode_point(data: bytes) -> tuple[int, int]:
    if not isinstance(data, (bytes, bytearray)) or len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("invalid compressed secp256k1 point")
    x = int.from_bytes(data[1:], "big")
    if x >= _SECP_P:
        raise ValueError("x >= P")
    y_sq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y_sq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != y_sq:
        raise ValueError("point not on curve")
    if (y & 1) != (data[0] & 1):
        y = _SECP_P - y
    return (x, y)


def verify_schnorr_signature(signature: bytes, message: bytes, pubkey: bytes) -> bool:
    """Verify 65-byte ErgoScript-compatible secp256k1 Strong Fiat-Shamir Schnorr signature."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 65:
        return False
    a_bytes = bytes(signature[:33])
    z_bytes = bytes(signature[33:65])
    if z_bytes[0] >= 0x80:
        return False
    z = int.from_bytes(z_bytes, "big")
    if not (1 <= z < _SECP_N):
        return False
    try:
        x_point = _secp_decode_point(pubkey)
        a_point = _secp_decode_point(a_bytes)
    except ValueError:
        return False
    e_bytes = hashlib.blake2b(a_bytes + message + bytes(pubkey), digest_size=32).digest()
    if e_bytes[0] >= 0x80:
        return False
    e = int.from_bytes(e_bytes, "big")
    if e == 0 or e >= _SECP_N:
        return False
    lhs = _secp_point_mul(z, _SECP_G)
    rhs = _secp_point_add(a_point, _secp_point_mul(e, x_point))
    return lhs is not None and lhs == rhs


def _eligible(key: Any) -> bool:
    return (isinstance(key, dict) and key.get("kty") == "RSA"
            and key.get("alg") in (None, "RS256") and key.get("use") in (None, "sig"))


def _verify_rs256_raw(signing_input: bytes, signature: bytes, n: int, e: int) -> bool:
    if not isinstance(signature, bytes) or not isinstance(signing_input, bytes):
        return False
    if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
        return False
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if not 0 <= s < n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = _SHA256_DER + hashlib.sha256(signing_input).digest()
    if k < len(t) + 11:
        return False
    expected_em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected_em)


def verify_rs256_signature(signing_input: bytes, signature: bytes, jwk: dict[str, Any]) -> bool:
    """RFC 8017 section 8.2.2, with the exact SHA-256 DER DigestInfo."""
    if not _eligible(jwk) or not isinstance(signature, bytes) or not isinstance(signing_input, bytes):
        return False
    try:
        n = int.from_bytes(_b64url(jwk.get("n")), "big")
        e = int.from_bytes(_b64url(jwk.get("e")), "big")
    except ValueError:
        return False
    return _verify_rs256_raw(signing_input, signature, n, e)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _check_url(url: str, *, https_only: bool) -> None:
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise AttestationVerificationError("E_URL", "invalid URL or disallowed transport")
    if "#" in url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise AttestationVerificationError("E_URL", "invalid URL or disallowed transport")
    try:
        url.encode("utf-8")
        parts = urlsplit(url)
        port = parts.port
        if (
            parts.hostname
            and parts.username is None
            and parts.password is None
            and "@" not in (parts.netloc or "")
            and not (parts.netloc or "").endswith(":")
            and (port is None or 1 <= port <= 65535)
            and parts.scheme in (("https",) if https_only else ("http", "https"))
        ):
            return
    except (ValueError, UnicodeEncodeError):
        pass
    raise AttestationVerificationError("E_URL", "invalid URL or disallowed transport")


def _get_bytes(url: str, timeout: float) -> bytes:
    try:
        with urllib.request.build_opener(_NoRedirect).open(url, timeout=timeout) as response:
            raw = response.read(1_048_577)
            if response.status != 200 or len(raw) > 1_048_576:
                raise ValueError("invalid HTTP response")
            return raw
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise AttestationVerificationError("E_FETCH", f"could not read response from {urlsplit(url).hostname}") from exc


def _get_json(url: str, timeout: float) -> dict[str, Any]:
    raw = _get_bytes(url, timeout)
    try:
        return _json_object(raw)
    except (ValueError, RecursionError) as exc:
        raise AttestationVerificationError("E_FETCH", f"could not read JSON from {urlsplit(url).hostname}") from exc


def _keys(jwks: dict[str, Any]) -> list[dict[str, Any]]:
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys or not all(isinstance(k, dict) for k in keys):
        raise AttestationVerificationError("E_JWKS", "expected a nonempty signing key set")
    return keys


def fetch_gcp_jwks(discovery_url: str = OIDC_DISCOVERY_URL, timeout: float = 10.0) -> dict[str, Any]:
    """Use only operator-configured discovery endpoints, never a URL from a JWT."""
    _check_url(discovery_url, https_only=True)
    discovery = _get_json(discovery_url, timeout)
    if discovery.get("issuer") != EXPECTED_ISSUER:
        raise AttestationVerificationError("E_ISSUER", "unexpected discovery issuer")
    uri = discovery.get("jwks_uri")
    _check_url(uri, https_only=True)
    jwks = _get_json(uri, timeout)
    _keys(jwks)
    return jwks


def fetch_gcp_pki_root_pem(discovery_url: str = PKI_ROOT_DISCOVERY_URL, timeout: float = 10.0) -> bytes:
    """Fetch Google Confidential Space PKI Root CA certificate from operator-configured endpoint."""
    _check_url(discovery_url, https_only=True)
    discovery = _get_json(discovery_url, timeout)
    uri = discovery.get("root_ca_uri")
    _check_url(uri, https_only=True)
    host = (urlsplit(uri).hostname or "").lower()
    if host not in _ALLOWED_PKI_ROOT_HOSTS:
        raise AttestationVerificationError("E_PKI_ROOT", "unexpected PKI root CA host")
    raw = _get_bytes(uri, timeout).strip()
    if b"BEGIN CERTIFICATE" not in raw and not raw.startswith(b"\x30"):
        raise AttestationVerificationError("E_PKI_ROOT", "malformed PKI root certificate")
    return raw


def _verify_pki_x5c_and_signature(
    token: str,
    header: dict[str, Any],
    signature: bytes,
    *,
    pki_root_pem: bytes | None,
    now: int,
    clock_skew_sec: int,
) -> str:
    """Verify Google Confidential Space PKI JWT x5c certificate chain against pinned Root CA."""
    x5c = header.get("x5c")
    if not isinstance(x5c, list) or not 1 <= len(x5c) <= 5 or not all(isinstance(c, str) and c for c in x5c):
        raise AttestationVerificationError("E_PKI_CHAIN", "PKI token requires 1 to 5 x5c certificates")
    try:
        der_certs = [base64.b64decode(item, validate=True) for item in x5c]
    except Exception as exc:
        raise AttestationVerificationError("E_PKI_CHAIN", "malformed base64 in x5c certificate chain") from exc

    root_bytes = fetch_gcp_pki_root_pem() if pki_root_pem is None else pki_root_pem
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.hazmat.primitives.serialization import Encoding
    except ImportError as exc:
        raise AttestationVerificationError("E_PKI_CRYPTO", "cryptography package required for x5c PKI verification") from exc

    try:
        trusted_root = (
            x509.load_pem_x509_certificate(root_bytes)
            if b"BEGIN CERTIFICATE" in root_bytes
            else x509.load_der_x509_certificate(root_bytes)
        )
        chain = [x509.load_der_x509_certificate(d) for d in der_certs]
    except Exception as exc:
        raise AttestationVerificationError("E_PKI_CHAIN", "failed to parse X.509 certificates") from exc

    trusted_root_der = trusted_root.public_bytes(Encoding.DER)
    if chain[-1].public_bytes(Encoding.DER) != trusted_root_der:
        chain.append(trusted_root)
    if len(chain) < 2:
        raise AttestationVerificationError("E_PKI_CHAIN", "PKI chain must include leaf and trusted root CA")
    seen_der = [c.public_bytes(Encoding.DER) for c in chain]
    if len(set(seen_der)) != len(seen_der):
        raise AttestationVerificationError("E_PKI_CHAIN", "duplicate certificate in x5c chain")

    if not _numeric(now) or not _numeric(clock_skew_sec) or clock_skew_sec < 0:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    try:
        now_dt = datetime.fromtimestamp(now, tz=timezone.utc)
        skew = timedelta(seconds=clock_skew_sec)
        _ = now_dt + skew
        _ = now_dt - skew
    except (OverflowError, OSError, ValueError) as exc:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance") from exc
    recognized_critical_oids = frozenset({
        x509.oid.ExtensionOID.BASIC_CONSTRAINTS,
        x509.oid.ExtensionOID.KEY_USAGE,
        x509.oid.ExtensionOID.EXTENDED_KEY_USAGE,
        x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        x509.oid.ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
        x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
    })
    for idx, cert in enumerate(chain):
        nvb = cert.not_valid_before_utc
        nva = cert.not_valid_after_utc
        if now_dt + skew < nvb or now_dt - skew > nva:
            raise AttestationVerificationError("E_PKI_EXPIRED", f"certificate {idx} outside validity window")
        # RFC 5280 §4.2: fail closed on any unrecognized critical X.509 extension.
        for ext in cert.extensions:
            if ext.critical and ext.oid not in recognized_critical_oids:
                raise AttestationVerificationError(
                    "E_PKI_CHAIN",
                    f"certificate {idx} carries unrecognized critical extension {ext.oid.dotted_string}",
                )
        is_leaf = idx == 0
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            bc = None
        if is_leaf:
            if bc is not None and bc.ca:
                raise AttestationVerificationError("E_PKI_CHAIN", "leaf certificate must not be a CA")
            try:
                ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
                if not ku.digital_signature:
                    raise AttestationVerificationError("E_PKI_CHAIN", "leaf certificate KeyUsage lacks digitalSignature")
            except x509.ExtensionNotFound:
                pass
        else:
            if bc is None or not bc.ca:
                raise AttestationVerificationError("E_PKI_CHAIN", f"issuer certificate {idx} lacks CA BasicConstraints")
            if bc.path_length is not None and (idx - 1) > bc.path_length:
                raise AttestationVerificationError("E_PKI_CHAIN", f"issuer certificate {idx} pathLenConstraint violated")
            try:
                ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            except x509.ExtensionNotFound as exc:
                raise AttestationVerificationError(
                    "E_PKI_CHAIN",
                    f"issuer certificate {idx} missing mandatory KeyUsage(keyCertSign)",
                ) from exc
            if not ku.key_cert_sign:
                raise AttestationVerificationError("E_PKI_CHAIN", f"issuer certificate {idx} lacks keyCertSign")

    for idx in range(len(chain) - 1):
        child, parent = chain[idx], chain[idx + 1]
        if child.issuer != parent.subject:
            raise AttestationVerificationError("E_PKI_CHAIN", f"certificate {idx} issuer mismatch")
        sig_hash = child.signature_hash_algorithm
        if sig_hash is None or sig_hash.name.lower() not in ("sha256", "sha384", "sha512"):
            raise AttestationVerificationError("E_PKI_CHAIN", f"weak or unsupported certificate hash on cert {idx}")
        pub = parent.public_key()
        try:
            if isinstance(pub, rsa.RSAPublicKey):
                sig_params = child.signature_algorithm_parameters
                pad = sig_params if isinstance(sig_params, padding.PSS) else padding.PKCS1v15()
                pub.verify(child.signature, child.tbs_certificate_bytes, pad, sig_hash)
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(sig_hash))
            else:
                raise AttestationVerificationError("E_PKI_CHAIN", "unsupported issuer public key algorithm")
        except AttestationVerificationError:
            raise
        except Exception as exc:
            raise AttestationVerificationError("E_PKI_CHAIN", f"certificate {idx} signature verification failed") from exc

    if chain[-1].public_bytes(Encoding.DER) != trusted_root_der:
        raise AttestationVerificationError("E_PKI_ROOT", "chain does not terminate at trusted root CA")

    leaf_pub = chain[0].public_key()
    if not isinstance(leaf_pub, rsa.RSAPublicKey):
        raise AttestationVerificationError("E_PKI_CHAIN", "expected RSA leaf key for RS256 PKI JWT")
    nums = leaf_pub.public_numbers()
    signed = token.rsplit(".", 1)[0].encode("ascii")
    if not _verify_rs256_raw(signed, signature, nums.n, nums.e):
        raise AttestationVerificationError("E_SIGNATURE", "invalid RS256 PKI JWT signature")
    return "x5c-sha256:" + hashlib.sha256(chain[0].public_bytes(Encoding.DER)).hexdigest()[:16]


def _authenticate(
    token: str,
    jwks: dict[str, Any] | None,
    *,
    token_type: str = "auto",
    pki_root_pem: bytes | None = None,
    now: int,
    clock_skew_sec: int,
) -> tuple[dict[str, Any], str | None, str]:
    try:
        if isinstance(token, str) and token.endswith(".") and token.count(".") == 2:
            if _json_object(_b64url(token.split(".")[0])).get("alg") != "RS256":
                raise AttestationVerificationError("E_ALG", "RS256 required")
        header, claims, signature = decode_jwt_unverified(token)
    except AttestationVerificationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise AttestationVerificationError("E_JWT", "malformed compact JWT") from exc
    if header.get("alg") != "RS256" or "crit" in header or "b64" in header:
        raise AttestationVerificationError("E_ALG", "ordinary RS256 JWT required")

    if not isinstance(token_type, str):
        raise AttestationVerificationError("E_INPUT", "token_type must be auto, oidc, or pki")
    mode = token_type.lower()
    if mode not in ("auto", "oidc", "pki"):
        raise AttestationVerificationError("E_INPUT", "token_type must be auto, oidc, or pki")
    has_x5c = "x5c" in header
    if mode == "pki" or (mode == "auto" and has_x5c):
        kid = _verify_pki_x5c_and_signature(
            token, header, signature, pki_root_pem=pki_root_pem, now=now, clock_skew_sec=clock_skew_sec
        )
        return claims, kid, "PKI"

    kid = header.get("kid")
    if "kid" in header and (not isinstance(kid, str) or not kid):
        raise AttestationVerificationError("E_KID", "invalid signing key ID")
    keys = _keys(fetch_gcp_jwks() if jwks is None else jwks)
    matches = [k for k in keys if _eligible(k) and (kid is None or k.get("kid") == kid)]
    if len(matches) != 1:
        raise AttestationVerificationError("E_KID", "no unique matching RSA signing key")
    signed = token.rsplit(".", 1)[0].encode("ascii")
    if not verify_rs256_signature(signed, signature, matches[0]):
        raise AttestationVerificationError("E_SIGNATURE", "invalid RS256 signature")
    return claims, kid, "OIDC"


def _numeric(value: Any) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _check_identity(claims: dict[str, Any], audience: str, now: int, skew: int) -> None:
    if claims.get("iss") != EXPECTED_ISSUER:
        raise AttestationVerificationError("E_ISSUER", "unexpected token issuer")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    if (not isinstance(audience, str) or not audience or not all(isinstance(a, str) for a in audiences)
            or audience not in audiences):
        raise AttestationVerificationError("E_AUDIENCE", "expected audience missing or malformed")
    if not _numeric(now) or not _numeric(skew) or skew < 0:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    for field in ("iat", "exp", "nbf"):
        if field == "nbf" and field not in claims:
            continue
        if not _numeric(claims.get(field)):
            raise AttestationVerificationError("E_TIME", f"{field} must be a finite number")
    if claims["exp"] <= now - skew:
        raise AttestationVerificationError("E_EXPIRED", "token expired")
    if claims["iat"] > now + skew or claims.get("nbf", now) > now + skew:
        raise AttestationVerificationError("E_NOT_YET_VALID", "token is not yet valid")
    if claims["exp"] <= claims["iat"]:
        raise AttestationVerificationError("E_TIME", "exp must follow iat")


def _equal_text(actual: Any, expected: Any) -> bool:
    if not isinstance(actual, str) or not isinstance(expected, str):
        return False
    try:
        return hmac.compare_digest(actual.encode("utf-8"), expected.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def _verify_state_receipt_detailed(
    state_receipt: dict[str, Any],
    *,
    caller_nonce_hex: str,
    peer_pubkey_hex: str,
    ephemeral_pubkey_hex: str,
    expected_audience: str,
    expected_state_root: str | None,
    now: int,
    clock_skew_sec: int,
) -> tuple[str, dict[str, Any]]:
    if not isinstance(state_receipt, dict):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt must be a JSON object")
    schema = state_receipt.get("schema")
    if schema not in (STATE_RECEIPT_SCHEMA, STATE_RECEIPT_SCHEMA_V2):
        raise AttestationVerificationError("E_STATE_SIG", "unexpected state_receipt schema")
    if state_receipt.get("signature_alg") != EPHEMERAL_KEY_ALG:
        raise AttestationVerificationError("E_STATE_SIG", "unexpected state_receipt signature_alg")
    if not _equal_text(state_receipt.get("audience"), expected_audience):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt audience mismatch")
    if not _equal_text(str(state_receipt.get("caller_nonce_hex", "")).lower(), caller_nonce_hex.lower()):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt caller_nonce mismatch")
    if not _equal_text(str(state_receipt.get("peer_pubkey_hex", "")).lower(), peer_pubkey_hex.lower()):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt peer_pubkey mismatch")
    if not _equal_text(str(state_receipt.get("ephemeral_pubkey_hex", "")).lower(), ephemeral_pubkey_hex.lower()):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt ephemeral_pubkey mismatch")
    issued_at = state_receipt.get("issued_at")
    if type(issued_at) is not int or issued_at > now + clock_skew_sec or issued_at < now - 300 - clock_skew_sec:
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt issued_at outside freshness window")
    state_root = state_receipt.get("state_root_hex")
    if not isinstance(state_root, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){32,64}", state_root):
        raise AttestationVerificationError("E_STATE_ROOT", "malformed state_root_hex")
    state_root_norm = state_root.lower()
    if expected_state_root is not None:
        if not isinstance(expected_state_root, str):
            raise AttestationVerificationError("E_STATE_ROOT", "expected_state_root must be a hex string")
        if not _equal_text(state_root_norm, expected_state_root.lower()):
            raise AttestationVerificationError("E_STATE_ROOT", "state_receipt state_root_hex does not match live node root")
    sig_hex = state_receipt.get("signature_hex")
    if not isinstance(sig_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{130}", sig_hex):
        raise AttestationVerificationError("E_STATE_SIG", "malformed 65-byte Schnorr signature_hex")
    l1_meta: dict[str, Any] = {
        "schema": schema,
        "l1_vault_nft_id": None,
        "l1_vault_r8_hex": None,
        "l1_anchor_height": None,
        "l1_anchor_block_hash": None,
        "l1_anchor_verified": False,
    }
    try:
        if schema == STATE_RECEIPT_SCHEMA_V2:
            l1_nft = _opt_hex32(state_receipt.get("l1_vault_nft_id"), "l1_vault_nft_id")
            l1_r8 = _opt_hex32(state_receipt.get("l1_vault_r8_hex"), "l1_vault_r8_hex")
            l1_bh = _opt_hex32(state_receipt.get("l1_anchor_block_hash"), "l1_anchor_block_hash")
            l1_h = state_receipt.get("l1_anchor_height")
            l1_ok = state_receipt.get("l1_anchor_verified")
            if l1_h is not None and (type(l1_h) is not int or l1_h < 0):
                raise ValueError("l1_anchor_height must be a nonnegative integer or None")
            if not isinstance(l1_ok, bool):
                raise ValueError("l1_anchor_verified must be boolean")
            msg = build_state_receipt_message(
                caller_nonce_hex=caller_nonce_hex,
                peer_pubkey_hex=peer_pubkey_hex,
                ephemeral_pubkey_hex=ephemeral_pubkey_hex,
                state_root_hex=state_root_norm,
                audience=expected_audience,
                issued_at=issued_at,
                schema=STATE_RECEIPT_SCHEMA_V2,
                l1_vault_nft_id=l1_nft,
                l1_vault_r8_hex=l1_r8,
                l1_anchor_height=l1_h,
                l1_anchor_block_hash=l1_bh,
                l1_anchor_verified=l1_ok,
            )
            l1_meta.update({
                "l1_vault_nft_id": l1_nft,
                "l1_vault_r8_hex": l1_r8,
                "l1_anchor_height": l1_h,
                "l1_anchor_block_hash": l1_bh,
                "l1_anchor_verified": l1_ok,
            })
        else:
            msg = build_state_receipt_message(
                caller_nonce_hex=caller_nonce_hex,
                peer_pubkey_hex=peer_pubkey_hex,
                ephemeral_pubkey_hex=ephemeral_pubkey_hex,
                state_root_hex=state_root_norm,
                audience=expected_audience,
                issued_at=issued_at,
            )
        eph_bytes = _peer_bytes(ephemeral_pubkey_hex)
    except ValueError as exc:
        raise AttestationVerificationError("E_STATE_SIG", str(exc)) from exc
    if not verify_schnorr_signature(bytes.fromhex(sig_hex), msg, eph_bytes):
        raise AttestationVerificationError("E_STATE_SIG", "invalid in-enclave ephemeral Schnorr state signature")
    return state_root_norm, l1_meta


def _verify_state_receipt(
    state_receipt: dict[str, Any],
    *,
    caller_nonce_hex: str,
    peer_pubkey_hex: str,
    ephemeral_pubkey_hex: str,
    expected_audience: str,
    expected_state_root: str | None,
    now: int,
    clock_skew_sec: int,
) -> str:
    state_root_norm, _ = _verify_state_receipt_detailed(
        state_receipt,
        caller_nonce_hex=caller_nonce_hex,
        peer_pubkey_hex=peer_pubkey_hex,
        ephemeral_pubkey_hex=ephemeral_pubkey_hex,
        expected_audience=expected_audience,
        expected_state_root=expected_state_root,
        now=now,
        clock_skew_sec=clock_skew_sec,
    )
    return state_root_norm


EMPTY_AVL_DIGEST_HEX32 = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e1609"


def _crosscheck_l1_anchor(
    *,
    l1_meta: dict[str, Any],
    state_root_hex: str | None,
    peer_pubkey_hex: str,
    expected_vault_nft_id: str | None = None,
    require_l1_anchor: bool = False,
    live_l1_vault: dict[str, Any] | None = None,
    live_l1_height: int | None = None,
    live_l1_block_hash: str | None = None,
    max_anchor_age_blocks: int = 30,
) -> bool:
    """Enforce ProVerif/Tamarin TDX_L1_ANCHOR_SPEC §5.2 client-side anti-rollback cross-checks."""
    must_check = require_l1_anchor or (expected_vault_nft_id is not None) or (live_l1_vault is not None)
    if not must_check:
        return False
    if l1_meta.get("schema") != STATE_RECEIPT_SCHEMA_V2 or l1_meta.get("l1_anchor_verified") is not True:
        raise AttestationVerificationError(
            "E_L1_ANCHOR_UNVERIFIED",
            "enclave did not attest a verified Ergo L1 boot anchor (state_receipt/2 l1_anchor_verified=true required)",
        )
    attested_nft = l1_meta.get("l1_vault_nft_id")
    attested_r8 = l1_meta.get("l1_vault_r8_hex")
    attested_h = l1_meta.get("l1_anchor_height")
    attested_bh = l1_meta.get("l1_anchor_block_hash")
    if not attested_nft or not attested_r8 or type(attested_h) is not int or not attested_bh:
        raise AttestationVerificationError("E_L1_ANCHOR_UNVERIFIED", "incomplete L1 anchor fields in state_receipt/2")
    if expected_vault_nft_id is not None:
        exp_nft = _opt_hex32(expected_vault_nft_id, "expected_vault_nft_id")
        if not _equal_text(attested_nft.lower(), str(exp_nft).lower()):
            raise AttestationVerificationError("E_L1_VAULT_MISMATCH", "state_receipt l1_vault_nft_id mismatch")
    if live_l1_vault is None:
        if require_l1_anchor:
            raise AttestationVerificationError(
                "E_L1_ANCHOR_UNVERIFIED",
                "independent live Ergo L1 vault cross-check required when require_l1_anchor=True",
            )
        return False
    if not isinstance(live_l1_vault, dict):
        raise AttestationVerificationError("E_L1_ANCHOR_UNVERIFIED", "live_l1_vault must be a dict")
    live_nft = str(live_l1_vault.get("vault_nft_id") or "").lower()
    live_hot_pk = str(live_l1_vault.get("bank_hot_pubkey") or "").lower()
    live_r8 = str(live_l1_vault.get("avl_digest_r8") or "").lower()
    if not _equal_text(live_nft, attested_nft.lower()):
        raise AttestationVerificationError("E_L1_VAULT_MISMATCH", "live Ergo L1 vault NFT mismatch")
    if not _equal_text(live_hot_pk, peer_pubkey_hex.lower()):
        raise AttestationVerificationError(
            "E_HOTKEY_ROTATED_OR_MISMATCH",
            "live Ergo L1 V17 vault R4 bankHotPk does not match attested peer_pubkey_hex",
        )
    if not _equal_text(live_r8, attested_r8.lower()):
        raise AttestationVerificationError(
            "E_L1_STATE_ROLLBACK",
            "attested l1_vault_r8_hex does not match current confirmed Ergo L1 V17_Vault.R8 (rollback detected)",
        )
    if live_r8 == ("00" * 32):
        abc = live_l1_vault.get("active_bill_count", 0)
        if type(abc) is not int or abc != 0:
            raise AttestationVerificationError(
                "E_L1_STATE_ROLLBACK",
                "genesis zero R8 invalid when live Ergo L1 vault has active_bill_count > 0",
            )
        if state_root_hex is not None and not _equal_text(state_root_hex[:64].lower(), EMPTY_AVL_DIGEST_HEX32):
            raise AttestationVerificationError(
                "E_L1_STATE_ROLLBACK",
                "genesis zero R8 requires attested state_root_hex[:64] to match empty Scorex AVL+ digest",
            )
    elif state_root_hex is not None:
        if not _equal_text(state_root_hex[:64].lower(), live_r8):
            raise AttestationVerificationError(
                "E_L1_STATE_ROLLBACK",
                "attested AVL+ state_root_hex[:64] diverges from confirmed Ergo L1 V17_Vault.R8",
            )
    if live_l1_height is not None:
        if type(live_l1_height) is not int or type(max_anchor_age_blocks) is not int:
            raise AttestationVerificationError("E_L1_ANCHOR_UNVERIFIED", "live_l1_height and max_anchor_age_blocks must be integers")
        if attested_h > live_l1_height:
            raise AttestationVerificationError(
                "E_L1_ANCHOR_FUTURE",
                f"attested l1_anchor_height {attested_h} exceeds live Ergo L1 height {live_l1_height}",
            )
        if max_anchor_age_blocks >= 0 and live_l1_height - attested_h > max_anchor_age_blocks:
            raise AttestationVerificationError(
                "E_L1_ANCHOR_STALE",
                f"attested l1_anchor_height {attested_h} is stale vs live Ergo L1 height {live_l1_height}",
            )
    expected_bh = live_l1_block_hash or live_l1_vault.get("anchor_block_hash") or (
        live_l1_vault.get("best_block_id")
        if live_l1_height is not None and int(attested_h) == int(live_l1_height)
        else None
    )
    if expected_bh is not None:
        if not _equal_text(str(attested_bh).lower(), str(expected_bh).lower()):
            raise AttestationVerificationError(
                "E_L1_BLOCK_HASH_MISMATCH",
                "attested l1_anchor_block_hash does not match confirmed Ergo L1 block hash",
            )
    return True


def verify_attestation_token(
    token: str,
    *,
    expected_digest: str | None = None,
    caller_nonce: bytes | str,
    peer_pubkey: bytes | str,
    jwks: dict[str, Any] | None = None,
    expected_audience: str = DEFAULT_AUDIENCE,
    now_ts: int | None = None,
    clock_skew_sec: int = 60,
    ephemeral_pubkey: bytes | str | None = None,
    pq_hybrid_pubkey: bytes | str | None = None,
    state_receipt: dict[str, Any] | None = None,
    expected_state_root: str | None = None,
    expected_vault_nft_id: str | None = None,
    require_l1_anchor: bool = False,
    live_l1_vault: dict[str, Any] | None = None,
    live_l1_height: int | None = None,
    live_l1_block_hash: str | None = None,
    max_anchor_age_blocks: int = 30,
    token_type: str = "auto",
    pki_root_pem: bytes | None = None,
    allow_unpinned_digest: bool = False,
    dcap_quote: bytes | bytearray | str | None = None,
    dcap_collateral: TdxDcapCollateral | None = None,
    dcap_policy: TdxDcapPolicy | None = None,
    require_dcap: bool = False,
) -> AttestationVerificationResult:
    """Authenticate evidence against local policy and an independently held challenge."""
    digest_pinned = expected_digest is not None
    if digest_pinned:
        if not isinstance(expected_digest, str) or not _DIGEST_RE.fullmatch(expected_digest):
            raise AttestationVerificationError("E_EXPECTED_DIGEST", "expected sha256: and 64 lowercase hex digits")
    elif not allow_unpinned_digest:
        raise AttestationVerificationError("E_EXPECTED_DIGEST", "expected_digest is required")

    try:
        peer_hex = _peer_bytes(peer_pubkey).hex()
        nonce_bytes = _nonce_bytes(caller_nonce)
        nonce_hex = nonce_bytes.hex()
        eph_hex: str | None = None
        eph_sha: str | None = None
        pq_sha: str | None = None
        if pq_hybrid_pubkey is not None:
            if ephemeral_pubkey is None:
                raise AttestationVerificationError(
                    "E_BINDING_INPUT",
                    "pq_hybrid_pubkey binding (valun-tee-bind/3) requires ephemeral_pubkey",
                )
            eph_bytes = _peer_bytes(ephemeral_pubkey)
            eph_hex = eph_bytes.hex()
            if hmac.compare_digest(eph_hex, peer_hex):
                raise AttestationVerificationError(
                    "E_EPHEMERAL_REUSE",
                    "ephemeral RAM-only pubkey must be distinct from persistent bank peer_pubkey",
                )
            eph_sha = compute_ephemeral_pubkey_hash(eph_bytes).hex()
            pq_bytes = _pq_hybrid_pubkey_bytes(pq_hybrid_pubkey)
            pq_sha = compute_pq_hybrid_pubkey_hash(pq_bytes).hex()
            binding = compute_pq_binding_hash(caller_nonce, peer_pubkey, eph_bytes, pq_bytes)
        elif ephemeral_pubkey is not None:
            eph_bytes = _peer_bytes(ephemeral_pubkey)
            eph_hex = eph_bytes.hex()
            if hmac.compare_digest(eph_hex, peer_hex):
                raise AttestationVerificationError(
                    "E_EPHEMERAL_REUSE",
                    "ephemeral RAM-only pubkey must be distinct from persistent bank peer_pubkey",
                )
            eph_sha = compute_ephemeral_pubkey_hash(eph_bytes).hex()
            binding = compute_ephemeral_binding_hash(nonce_bytes, peer_pubkey, eph_bytes)
        else:
            binding = compute_binding_hash(nonce_bytes, peer_pubkey)
    except AttestationVerificationError:
        raise
    except ValueError as exc:
        raise AttestationVerificationError("E_BINDING_INPUT", str(exc)) from exc

    if now_ts is not None and not _numeric(now_ts):
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    if not _numeric(clock_skew_sec) or clock_skew_sec < 0:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    now = int(time.time()) if now_ts is None else now_ts
    claims, kid, resolved_type = _authenticate(
        token, jwks, token_type=token_type, pki_root_pem=pki_root_pem, now=now, clock_skew_sec=clock_skew_sec
    )
    _check_identity(claims, expected_audience, now, clock_skew_sec)
    if claims.get("hwmodel") != EXPECTED_HWMODEL:
        raise AttestationVerificationError("E_HWMODEL", "Intel TDX (GCP_INTEL_TDX) required")
    if claims.get("swname") != EXPECTED_SWNAME:
        raise AttestationVerificationError("E_SWNAME", "Confidential Space required")
    if claims.get("secboot") is not True:
        raise AttestationVerificationError("E_SECBOOT", "secure boot must be true")
    if claims.get("dbgstat") != EXPECTED_DBGSTAT:
        raise AttestationVerificationError("E_DBGSTAT", "debug must be disabled since boot")
    submods = claims.get("submods")
    container = submods.get("container") if isinstance(submods, dict) else None
    actual_digest = container.get("image_digest") if isinstance(container, dict) else None
    if not isinstance(actual_digest, str) or not _DIGEST_RE.fullmatch(actual_digest):
        raise AttestationVerificationError("E_DIGEST", "container image digest missing or malformed")
    if digest_pinned and not _equal_text(actual_digest, expected_digest):
        raise AttestationVerificationError("E_DIGEST", "container image digest mismatch")
    nonces = claims.get("eat_nonce")
    if isinstance(nonces, str):
        nonces = [nonces]
    if not isinstance(nonces, list) or not any(_equal_text(x, binding) for x in nonces):
        raise AttestationVerificationError("E_BINDING", "challenge or key binding does not match eat_nonce")

    verified_state_root: str | None = None
    state_sig_ok = False
    l1_meta: dict[str, Any] = {
        "schema": None,
        "l1_vault_nft_id": None,
        "l1_vault_r8_hex": None,
        "l1_anchor_height": None,
        "l1_anchor_block_hash": None,
        "l1_anchor_verified": False,
    }
    if state_receipt is not None:
        if eph_hex is None:
            raise AttestationVerificationError("E_STATE_SIG", "state_receipt requires ephemeral_pubkey")
        verified_state_root, l1_meta = _verify_state_receipt_detailed(
            state_receipt,
            caller_nonce_hex=nonce_hex,
            peer_pubkey_hex=peer_hex,
            ephemeral_pubkey_hex=eph_hex,
            expected_audience=expected_audience,
            expected_state_root=expected_state_root,
            now=now,
            clock_skew_sec=clock_skew_sec,
        )
        state_sig_ok = True
    l1_crosscheck_ok = _crosscheck_l1_anchor(
        l1_meta=l1_meta,
        state_root_hex=verified_state_root,
        peer_pubkey_hex=peer_hex,
        expected_vault_nft_id=expected_vault_nft_id,
        require_l1_anchor=require_l1_anchor,
        live_l1_vault=live_l1_vault,
        live_l1_height=live_l1_height,
        live_l1_block_hash=live_l1_block_hash,
        max_anchor_age_blocks=max_anchor_age_blocks,
    )

    dcap_res: TdxDcapVerificationResult | None = None
    if require_dcap or dcap_quote is not None:
        if dcap_quote is None or dcap_quote == b"" or dcap_quote == "":
            raise AttestationVerificationError("E_DCAP_MISSING", "Intel TDX DCAP v4 quote required")
        if dcap_collateral is None or dcap_policy is None:
            raise AttestationVerificationError(
                "E_DCAP_POLICY", "dcap_collateral and dcap_policy are required for Intel TDX DCAP verification"
            )
        dcap_res = verify_tdx_dcap_quote(
            dcap_quote,
            collateral=dcap_collateral,
            policy=dcap_policy,
            caller_nonce=nonce_bytes,
            peer_pubkey=peer_hex,
            ephemeral_pubkey=eph_hex,
            pq_hybrid_pubkey=pq_hybrid_pubkey,
            now_ts=now,
            clock_skew_sec=clock_skew_sec,
            allow_v1_binding=(eph_hex is None),
        )

    return AttestationVerificationResult(
        issuer=claims["iss"],
        audience=expected_audience,
        kid=kid,
        iat=claims["iat"],
        exp=claims["exp"],
        verified_at=now,
        hwmodel=claims["hwmodel"],
        swname=claims["swname"],
        secboot=claims["secboot"],
        dbgstat=claims["dbgstat"],
        image_digest=actual_digest,
        digest_pinned=digest_pinned,
        caller_nonce_hex=nonce_hex,
        peer_pubkey_hex=peer_hex,
        binding_hash=binding,
        ephemeral_pubkey_hex=eph_hex,
        ephemeral_pubkey_sha256=eph_sha,
        pq_hybrid_pubkey_sha256=pq_sha,
        state_root_hex=verified_state_root,
        state_signature_verified=state_sig_ok,
        state_receipt_schema=l1_meta["schema"],
        l1_vault_nft_id=l1_meta["l1_vault_nft_id"],
        l1_vault_r8_hex=l1_meta["l1_vault_r8_hex"],
        l1_anchor_height=l1_meta["l1_anchor_height"],
        l1_anchor_block_hash=l1_meta["l1_anchor_block_hash"],
        l1_anchor_verified=bool(l1_meta["l1_anchor_verified"]),
        l1_client_crosscheck_verified=l1_crosscheck_ok,
        token_type=resolved_type,
        pki_verified=(resolved_type == "PKI"),
        dcap_verified=(dcap_res is not None),
        dcap_mrtd_hex=dcap_res.mrtd_hex if dcap_res is not None else None,
        dcap_tcb_status=dcap_res.tcb_status if dcap_res is not None else None,
        dcap_fmspc_hex=dcap_res.fmspc_hex if dcap_res is not None else None,
    )


def _fetch_live_v17_vault_for_crosscheck(
    vault_nft_id: str,
    *,
    anchor_height: int | None = None,
) -> tuple[dict[str, Any], int | None, str | None]:
    """Independently fetch and decode the live Ergo L1 V17 vault box, tip height, and confirmed anchor block hash."""
    from valun_core.ergo_mainnet import ErgoMainnetClient, decode_v17_dark_bank_box

    client = ErgoMainnetClient()
    boxes = client.fetch_unspent_boxes_by_token_id(vault_nft_id, limit=5)
    if not boxes:
        raise AttestationVerificationError("E_L1_VAULT_MISMATCH", f"no unspent Ergo L1 box found for NFT {vault_nft_id}")
    decoded = decode_v17_dark_bank_box(
        boxes[0],
        expected_v17_bill_hash=client.v17_batch_bill_meta["ergo_tree_blake2b256"],
        expected_v14_bill_hash=client.v14_btc_bill_meta["ergo_tree_blake2b256"],
    )
    if not decoded.get("valid_v17_dark_bank") or not decoded.get("invariants_ok"):
        raise AttestationVerificationError("E_L1_VAULT_MISMATCH", "live Ergo L1 V17 vault failed invariant decode")
    info = client.fetch_explorer_state()
    if not (isinstance(info, dict) and info.get("reachable")):
        info = client.fetch_node_info(client.primary_url)
    height = int(info["full_height"]) if isinstance(info, dict) and info.get("reachable") and isinstance(info.get("full_height"), int) else None
    best_bh = info.get("best_block_id") if isinstance(info, dict) and isinstance(info.get("best_block_id"), str) and len(info["best_block_id"]) == 64 else None
    anchor_bh: str | None = None
    if isinstance(anchor_height, int):
        if height is not None and anchor_height == height and best_bh:
            anchor_bh = best_bh.lower()
        elif height is None or anchor_height <= height:
            anchor_bh = client.fetch_block_id_at_height(anchor_height)
    return decoded, height, anchor_bh


def _cbor_uint(major: int, value: int) -> bytes:
    if type(value) is not int or value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard integer out of uint64 range")
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return bytes([prefix | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + value.to_bytes(4, "big")
    return bytes([prefix | 27]) + value.to_bytes(8, "big")


def _cbor_bytes(raw: bytes) -> bytes:
    return _cbor_uint(2, len(raw)) + raw


def _cbor_text(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _cbor_uint(3, len(raw)) + raw


def _verify_peer_card_json(card: dict[str, Any], *, expected_bank_pubkey_hex: str) -> str | None:
    """Verify canonical `PeerCard` Schnorr signature over `/valun/p2p/card.json` (including `pq_hybrid_pubkey`)."""
    peer_id = card.get("peer_id")
    if not isinstance(peer_id, str) or not (1 <= len(peer_id) <= 128):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard peer_id missing or invalid")
    bank_pk_hex = card.get("bank_pubkey")
    if not isinstance(bank_pk_hex, str) or not _equal_text(bank_pk_hex.lower(), expected_bank_pubkey_hex.lower()):
        raise AttestationVerificationError("E_CARD", "PeerCard bank_pubkey mismatch")
    try:
        bank_pk = _peer_bytes(bank_pk_hex)
    except ValueError as exc:
        raise AttestationVerificationError("E_CARD", str(exc)) from exc
    endpoint_url = card.get("endpoint_url")
    if not isinstance(endpoint_url, str) or not endpoint_url:
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard endpoint_url missing or invalid")
    caps = card.get("capabilities")
    if not isinstance(caps, list) or not all(isinstance(c, str) and 1 <= len(c) <= 64 for c in caps):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard capabilities missing or invalid")
    if caps != sorted(set(caps)):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard capabilities must be sorted and unique")
    created_at = card.get("created_at")
    if type(created_at) is not int or created_at < 0 or created_at > (1 << 63) - 1:
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard created_at missing or invalid")
    sig_hex = card.get("signature_hex")
    if not isinstance(sig_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{130}", sig_hex):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard signature_hex missing or invalid")
    sig65 = bytes.fromhex(sig_hex)

    raw_pq = card.get("pq_hybrid_pubkey")
    pq_bytes: bytes | None = None
    if raw_pq is not None and raw_pq != "":
        try:
            pq_bytes = _pq_hybrid_pubkey_bytes(raw_pq)
        except ValueError as exc:
            raise AttestationVerificationError("E_CARD_SIGNATURE", f"PeerCard pq_hybrid_pubkey invalid: {exc}") from exc

    caps_cbor = _cbor_uint(4, len(caps)) + b"".join(_cbor_text(c) for c in caps)
    head_pairs = (
        b"\x00\x01"
        + b"\x01" + _cbor_text(peer_id)
        + b"\x02" + _cbor_bytes(bank_pk)
        + b"\x03" + _cbor_text(endpoint_url)
        + b"\x04" + caps_cbor
        + b"\x05" + _cbor_uint(0, created_at)
    )
    unsigned_cbor = (
        _cbor_uint(5, 7 if pq_bytes is not None else 6)
        + head_pairs
        + ((b"\x07" + _cbor_bytes(pq_bytes)) if pq_bytes is not None else b"")
    )
    signing_digest = hashlib.blake2b(b"valun/p2p/peer-card/1\x00" + unsigned_cbor, digest_size=32).digest()

    card_cbor_hex = card.get("card_cbor_hex")
    if card_cbor_hex is not None:
        signed_cbor = (
            _cbor_uint(5, 8 if pq_bytes is not None else 7)
            + head_pairs
            + b"\x06" + _cbor_bytes(sig65)
            + ((b"\x07" + _cbor_bytes(pq_bytes)) if pq_bytes is not None else b"")
        )
        if not isinstance(card_cbor_hex, str) or not _equal_text(card_cbor_hex.lower(), signed_cbor.hex()):
            raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard card_cbor_hex mismatch")

    if not verify_schnorr_signature(sig65, signing_digest, bank_pk):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "Invalid PeerCard Schnorr signature")
    return pq_bytes.hex() if pq_bytes is not None else None


def verify_remote_enclave(
    base_url: str,
    *,
    expected_digest: str | None = None,
    expected_pubkey: str | None = None,
    expected_audience: str | None = None,
    expected_vault_nft_id: str | None = None,
    require_l1_anchor: bool = False,
    live_l1_vault: dict[str, Any] | None = None,
    live_l1_height: int | None = None,
    live_l1_block_hash: str | None = None,
    max_anchor_age_blocks: int = 30,
    cross_check_card: bool = True,
    cross_check_health: bool = True,
    timeout: float = 15.0,
    jwks: dict[str, Any] | None = None,
    pki_root_pem: bytes | None = None,
    token_type: str = "auto",
    allow_unpinned_digest: bool = False,
    verify_pki_if_present: bool = True,
    require_ephemeral: bool = True,
    pq_hybrid_pubkey: bytes | str | None = None,
    require_pq_binding: bool = True,
    dcap_collateral: TdxDcapCollateral | None = None,
    dcap_policy: TdxDcapPolicy | None = None,
    require_dcap: bool = False,
) -> AttestationVerificationResult:
    _check_url(base_url, https_only=False)
    if "?" in base_url or "#" in base_url:
        raise AttestationVerificationError("E_URL", "base URL must omit query and fragment")
    base = base_url.rstrip("/")
    nonce = secrets.token_hex(32)
    q_extra = "&token_type=PKI" if token_type.lower() == "pki" else ""
    send_bind_pq = (
        require_pq_binding is True
        or pq_hybrid_pubkey is not None
        or (require_pq_binding is None and require_ephemeral)
    )
    if send_bind_pq:
        q_extra += "&bind_pq=1"
    if require_dcap:
        q_extra += "&include_dcap=1"
    evidence = _get_json(f"{base}/bank/attestation?nonce={nonce}{q_extra}", timeout)
    token = evidence.get("token")
    if evidence.get("enclave_mode") is not True or not isinstance(token, str) or not token:
        raise AttestationVerificationError("E_UNAVAILABLE", "live enclave token required")
    key = evidence.get("peer_pubkey_hex")
    if not isinstance(key, str) or (expected_pubkey is not None and expected_pubkey != key):
        raise AttestationVerificationError("E_PUBKEY", "missing or unexpected peer key")
    card_pq_key: str | None = None
    card_sig_verified = False
    if cross_check_card:
        card = _get_json(f"{base}/valun/p2p/card.json", timeout)
        if card.get("bank_pubkey") != key:
            raise AttestationVerificationError("E_CARD", "PeerCard bank_pubkey mismatch")
        has_card_pq = card.get("pq_hybrid_pubkey") not in (None, "")
        has_signed_card = has_card_pq or ("signature_hex" in card) or ("card_cbor_hex" in card)
        if has_signed_card:
            card_pq_key = _verify_peer_card_json(card, expected_bank_pubkey_hex=key)
            card_sig_verified = True

    eph_key = evidence.get("ephemeral_pubkey_hex")
    state_receipt = evidence.get("state_receipt")
    if require_ephemeral or evidence.get("schema") in ("valun-tee-attestation/2", "valun-tee-attestation/3"):
        if not isinstance(eph_key, str) or not eph_key:
            raise AttestationVerificationError("E_EPHEMERAL", "ephemeral_pubkey_hex required (anti-downgrade)")
        if not isinstance(state_receipt, dict):
            raise AttestationVerificationError("E_STATE_SIG", "signed state_receipt required (anti-downgrade)")

    pq_required = send_bind_pq or (card_pq_key is not None)
    if pq_required:
        ev_pq = evidence.get("pq_hybrid_pubkey_hex")
        if evidence.get("schema") != "valun-tee-attestation/3" or not isinstance(ev_pq, str) or not ev_pq:
            raise AttestationVerificationError(
                "E_PQ_DOWNGRADE",
                "enclave downgraded below valun-tee-attestation/3 while PQ binding is required",
            )
        if cross_check_card and not card_sig_verified:
            raise AttestationVerificationError(
                "E_CARD_SIGNATURE",
                "signed PeerCard required when cross_check_card and PQ binding are enabled",
            )

    evidence_pq_hex: str | None = None
    if evidence.get("schema") == "valun-tee-attestation/3":
        raw_ev_pq = evidence.get("pq_hybrid_pubkey_hex")
        if not isinstance(raw_ev_pq, str) or not raw_ev_pq:
            raise AttestationVerificationError("E_PQ_DOWNGRADE", "valun-tee-attestation/3 missing pq_hybrid_pubkey_hex")
        try:
            evidence_pq_hex = _pq_hybrid_pubkey_bytes(raw_ev_pq).hex()
        except ValueError as exc:
            raise AttestationVerificationError("E_BINDING_INPUT", str(exc)) from exc

    pinned_pq_hex: str | None = None
    if pq_hybrid_pubkey is not None:
        try:
            pinned_pq_hex = _pq_hybrid_pubkey_bytes(pq_hybrid_pubkey).hex()
        except ValueError as exc:
            raise AttestationVerificationError("E_BINDING_INPUT", str(exc)) from exc

    if pinned_pq_hex is not None and evidence_pq_hex is not None and not _equal_text(pinned_pq_hex, evidence_pq_hex):
        raise AttestationVerificationError("E_CARD", "pinned pq_hybrid_pubkey diverges from attested pq_hybrid_pubkey_hex")
    if evidence_pq_hex is not None and card_pq_key is not None and not _equal_text(evidence_pq_hex, card_pq_key):
        raise AttestationVerificationError("E_CARD", "PeerCard pq_hybrid_pubkey mismatch")
    if evidence_pq_hex is not None and card_sig_verified and card_pq_key is None:
        raise AttestationVerificationError("E_CARD", "signed PeerCard omitted pq_hybrid_pubkey attested by enclave")

    effective_pq_key: str | None = pinned_pq_hex if pinned_pq_hex is not None else evidence_pq_hex

    expected_state_root: str | None = None
    if cross_check_health and eph_key is not None:
        health = _get_json(f"{base}/health", timeout)
        live_root = health.get("avl_digest_hex")
        if isinstance(live_root, str) and live_root:
            expected_state_root = live_root
        live_eph = health.get("tee_ephemeral_pubkey")
        if isinstance(live_eph, str) and live_eph and not _equal_text(live_eph.lower(), eph_key.lower()):
            raise AttestationVerificationError("E_EPHEMERAL", "/health tee_ephemeral_pubkey mismatch")

    aud = expected_audience if expected_audience is not None else DEFAULT_AUDIENCE
    resolved_vault = live_l1_vault
    resolved_height = live_l1_height
    resolved_block_hash = live_l1_block_hash
    if require_l1_anchor and expected_vault_nft_id is None and resolved_vault is None:
        raise AttestationVerificationError(
            "E_L1_ANCHOR_UNVERIFIED",
            "--require-l1-anchor requires --expected-vault-nft-id (cannot skip independent Ergo L1 cross-check)",
        )
    if expected_vault_nft_id is not None and resolved_vault is None:
        sr_anchor_h = state_receipt.get("l1_anchor_height") if isinstance(state_receipt, dict) else None
        resolved_vault, resolved_height, fetched_bh = _fetch_live_v17_vault_for_crosscheck(
            expected_vault_nft_id,
            anchor_height=sr_anchor_h if type(sr_anchor_h) is int else None,
        )
        if resolved_block_hash is None:
            resolved_block_hash = fetched_bh
    raw_dcap_quote = evidence.get("dcap_quote_b64")
    if require_dcap and (
        evidence.get("dcap_available") is False
        or not isinstance(raw_dcap_quote, str)
        or not raw_dcap_quote.strip()
    ):
        raise AttestationVerificationError("E_DCAP_MISSING", "remote enclave omitted required Intel TDX DCAP v4 quote")
    use_dcap_quote = raw_dcap_quote if (require_dcap or (isinstance(raw_dcap_quote, str) and raw_dcap_quote and dcap_collateral is not None and dcap_policy is not None)) else None
    primary = verify_attestation_token(
        token,
        expected_digest=expected_digest,
        caller_nonce=nonce,
        peer_pubkey=key,
        jwks=jwks,
        expected_audience=aud,
        ephemeral_pubkey=eph_key,
        pq_hybrid_pubkey=effective_pq_key,
        state_receipt=state_receipt,
        expected_state_root=expected_state_root,
        expected_vault_nft_id=expected_vault_nft_id,
        require_l1_anchor=require_l1_anchor,
        live_l1_vault=resolved_vault,
        live_l1_height=resolved_height,
        live_l1_block_hash=resolved_block_hash,
        max_anchor_age_blocks=max_anchor_age_blocks,
        token_type=token_type,
        pki_root_pem=pki_root_pem,
        allow_unpinned_digest=allow_unpinned_digest,
        dcap_quote=use_dcap_quote,
        dcap_collateral=dcap_collateral,
        dcap_policy=dcap_policy,
        require_dcap=require_dcap,
    )

    pki_token = evidence.get("pki_token")
    if (verify_pki_if_present and primary.token_type == "OIDC"
            and isinstance(pki_token, str) and pki_token):
        pki_res = verify_attestation_token(
            pki_token,
            expected_digest=primary.image_digest,
            caller_nonce=nonce,
            peer_pubkey=key,
            expected_audience=aud,
            ephemeral_pubkey=eph_key,
            pq_hybrid_pubkey=effective_pq_key,
            state_receipt=state_receipt,
            expected_state_root=expected_state_root,
            expected_vault_nft_id=expected_vault_nft_id,
            require_l1_anchor=require_l1_anchor,
            live_l1_vault=resolved_vault,
            live_l1_height=resolved_height,
            live_l1_block_hash=resolved_block_hash,
            max_anchor_age_blocks=max_anchor_age_blocks,
            token_type="pki",
            pki_root_pem=pki_root_pem,
        )
        return AttestationVerificationResult(
            **{**primary.to_dict(), "token_type": "OIDC+PKI", "pki_verified": pki_res.pki_verified}
        )
    return primary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", nargs="?")
    parser.add_argument("--url", dest="url_flag", help="enclave base URL (alias for positional base_url)")
    parser.add_argument("--expected-digest", default=None, help="pinned sha256:<64-hex> OCI image digest")
    parser.add_argument("--expected-pubkey")
    parser.add_argument("--expected-vault-nft-id", default=None, help="expected 64-hex Ergo L1 V17 vault singleton NFT ID for anti-rollback cross-check")
    parser.add_argument("--require-l1-anchor", action="store_true", help="fail closed unless enclave attests a verified Ergo L1 boot anchor (state_receipt/2)")
    parser.add_argument("--require-pq-binding", action="store_true", help="fail closed unless enclave attests valun-tee-attestation/3 bound to pq_hybrid_pubkey (default)")
    parser.add_argument("--allow-legacy-no-pq", action="store_true", help="explicitly opt out of valun-tee-attestation/3 PQ binding for legacy v1.0 peers")
    parser.add_argument("--audience", default=None)
    parser.add_argument("--token-type", choices=("auto", "oidc", "pki"), default="auto")
    parser.add_argument("--skip-card-check", action="store_true")
    parser.add_argument("--skip-health-check", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--token-file", type=Path, help="raw compact JWT")
    parser.add_argument("--nonce")
    parser.add_argument("--pubkey")
    parser.add_argument("--ephemeral-pubkey")
    parser.add_argument("--jwks-file", type=Path, help="trusted JWKS snapshot, skips Google lookup")
    parser.add_argument("--pki-root-file", type=Path, help="trusted Google Confidential Space Root CA PEM/DER")
    parser.add_argument("--dcap-quote-file", type=Path, help="offline Intel TDX DCAP v4 quote (raw binary or base64)")
    parser.add_argument("--dcap-root-ca-file", type=Path, help="pinned offline Intel SGX/TDX Root CA PEM/DER")
    parser.add_argument("--dcap-pck-crl-file", type=Path, help="offline PCK CA X.509 CRL PEM/DER")
    parser.add_argument("--dcap-root-crl-file", type=Path, help="offline Intel Root CA X.509 CRL PEM/DER")
    parser.add_argument("--dcap-tcb-info-file", type=Path, help="offline signed Intel TDX TCB Info v3 JSON")
    parser.add_argument("--dcap-tcb-signing-cert-file", type=Path, help="offline Intel TCB Signing cert PEM/DER")
    parser.add_argument("--dcap-qe-identity-file", type=Path, help="offline signed Intel TD_QE Enclave Identity v2 JSON")
    parser.add_argument("--release-measurements-file", type=Path, help="enclave/RELEASE_MEASUREMENTS.json with pinned MRTD/RTMR0-3")
    parser.add_argument("--expected-mrtd", default=None, help="pinned 96-hex TDX MRTD SHA-384")
    parser.add_argument("--expected-rtmr0", default=None, help="pinned 96-hex TDX RTMR0 SHA-384")
    parser.add_argument("--expected-rtmr1", default=None, help="pinned 96-hex TDX RTMR1 SHA-384")
    parser.add_argument("--expected-rtmr2", default=None, help="pinned 96-hex TDX RTMR2 SHA-384")
    parser.add_argument("--expected-rtmr3", default=None, help="pinned 96-hex TDX RTMR3 SHA-384")
    parser.add_argument("--require-dcap", action="store_true", help="fail closed unless offline Intel TDX DCAP v4 quote verifies")
    args = parser.parse_args(argv)

    if args.base_url and args.url_flag:
        parser.error("specify either positional base_url or --url, not both")
    target_url = args.url_flag or args.base_url
    expected_digest = args.expected_digest or os.environ.get("VALUN_EXPECTED_ENCLAVE_DIGEST", "").strip() or None
    standalone_dcap = bool(args.dcap_quote_file and not args.token_file and not target_url)

    if standalone_dcap:
        if not args.nonce or not args.pubkey or not args.ephemeral_pubkey:
            parser.error("standalone --dcap-quote-file requires --nonce, --pubkey, and --ephemeral-pubkey")
        if not args.dcap_root_ca_file:
            parser.error("standalone --dcap-quote-file requires --dcap-root-ca-file")
    elif args.token_file:
        if target_url or not args.nonce or not args.pubkey or args.expected_pubkey or args.skip_card_check:
            parser.error("use --token-file with --nonce and --pubkey and omit remote options")
        if expected_digest is None:
            parser.error("--expected-digest is required with --token-file")
    elif not target_url or args.nonce or args.pubkey:
        parser.error("provide base_url / --url, --token-file, or --dcap-quote-file")
    if args.require_l1_anchor and not args.expected_vault_nft_id:
        parser.error("--require-l1-anchor requires --expected-vault-nft-id")

    audience = args.audience if args.audience is not None else (
        target_url.rstrip("/") if target_url and target_url.startswith("https://") else DEFAULT_AUDIENCE
    )

    def _load_dcap_inputs() -> tuple[bytes | str | None, TdxDcapCollateral | None, TdxDcapPolicy | None]:
        raw_quote: bytes | str | None = None
        if args.dcap_quote_file:
            qbytes = args.dcap_quote_file.read_bytes()
            stripped = qbytes.strip()
            if stripped and re.fullmatch(rb"[A-Za-z0-9+/=\r\n]+", stripped):
                raw_quote = stripped.decode("ascii")
            else:
                raw_quote = qbytes
        collateral_obj: TdxDcapCollateral | None = None
        if args.dcap_root_ca_file:
            collateral_obj = TdxDcapCollateral(
                intel_root_ca_pem=args.dcap_root_ca_file.read_bytes(),
                pck_crl_pem=args.dcap_pck_crl_file.read_bytes() if args.dcap_pck_crl_file else None,
                root_ca_crl_pem=args.dcap_root_crl_file.read_bytes() if args.dcap_root_crl_file else None,
                tcb_info_json=args.dcap_tcb_info_file.read_bytes() if args.dcap_tcb_info_file else None,
                tcb_signing_cert_pem=args.dcap_tcb_signing_cert_file.read_bytes() if args.dcap_tcb_signing_cert_file else None,
                qe_identity_json=args.dcap_qe_identity_file.read_bytes() if args.dcap_qe_identity_file else None,
            )
        policy_obj: TdxDcapPolicy | None = None
        if args.release_measurements_file:
            overrides: dict[str, Any] = {}
            for k in ("expected_mrtd", "expected_rtmr0", "expected_rtmr1", "expected_rtmr2", "expected_rtmr3"):
                val = getattr(args, k)
                if val is not None:
                    overrides[k] = val
            policy_obj = TdxDcapPolicy.from_release_measurements(args.release_measurements_file, **overrides)
        elif any(
            getattr(args, k) is not None
            for k in ("expected_mrtd", "expected_rtmr0", "expected_rtmr1", "expected_rtmr2", "expected_rtmr3")
        ):
            policy_obj = TdxDcapPolicy(
                expected_mrtd=args.expected_mrtd,
                expected_rtmr0=args.expected_rtmr0,
                expected_rtmr1=args.expected_rtmr1,
                expected_rtmr2=args.expected_rtmr2,
                expected_rtmr3=args.expected_rtmr3,
                require_qe_identity=bool(args.dcap_qe_identity_file),
            )
        return raw_quote, collateral_obj, policy_obj

    try:
        dcap_quote_in, dcap_collateral_in, dcap_policy_in = _load_dcap_inputs()
        if standalone_dcap:
            if dcap_collateral_in is None or dcap_policy_in is None:
                raise AttestationVerificationError(
                    "E_DCAP_POLICY", "standalone DCAP verification requires pinned measurements and collateral"
                )
            dcap_result = verify_tdx_dcap_quote(
                dcap_quote_in,
                collateral=dcap_collateral_in,
                policy=dcap_policy_in,
                caller_nonce=args.nonce,
                peer_pubkey=args.pubkey,
                ephemeral_pubkey=args.ephemeral_pubkey,
            )
            if args.json:
                print(json.dumps(dcap_result.to_dict()))
            else:
                print(
                    f"Verified Intel TDX DCAP v{dcap_result.quote_version} "
                    f"mrtd={dcap_result.mrtd_hex[:16]}... fmspc={dcap_result.fmspc_hex} "
                    f"tcb={dcap_result.tcb_status}"
                )
            return 0
        keys = _json_object(args.jwks_file.read_bytes()) if args.jwks_file else None
        root_pem = args.pki_root_file.read_bytes() if args.pki_root_file else None
        if args.token_file:
            result = verify_attestation_token(
                args.token_file.read_text(encoding="utf-8").strip(),
                expected_digest=expected_digest,
                caller_nonce=args.nonce,
                peer_pubkey=args.pubkey,
                ephemeral_pubkey=args.ephemeral_pubkey,
                jwks=keys,
                pki_root_pem=root_pem,
                token_type=args.token_type,
                expected_audience=audience,
                dcap_quote=dcap_quote_in,
                dcap_collateral=dcap_collateral_in,
                dcap_policy=dcap_policy_in,
                require_dcap=bool(args.require_dcap),
            )
        else:
            result = verify_remote_enclave(
                target_url,
                expected_digest=expected_digest,
                expected_pubkey=args.expected_pubkey,
                expected_vault_nft_id=args.expected_vault_nft_id,
                require_l1_anchor=bool(args.require_l1_anchor),
                require_pq_binding=bool(args.require_pq_binding) or (not args.allow_legacy_no_pq),
                expected_audience=audience,
                cross_check_card=not args.skip_card_check,
                cross_check_health=not args.skip_health_check,
                jwks=keys,
                pki_root_pem=root_pem,
                token_type=args.token_type,
                allow_unpinned_digest=(expected_digest is None),
                dcap_collateral=dcap_collateral_in,
                dcap_policy=dcap_policy_in,
                require_dcap=bool(args.require_dcap),
            )
    except (OSError, ValueError, RecursionError) as exc:
        code = getattr(exc, "code", "E_INPUT")
        message = getattr(exc, "message", str(exc))
        if args.json:
            print(json.dumps({"ok": False, "error": code, "message": message}))
        else:
            print(f"{code}: {message}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result.to_dict()))
    else:
        pin_note = "pinned" if result.digest_pinned else "unpinned"
        eph_note = (
            f" eph={result.ephemeral_pubkey_hex[:16]}... state_sig={result.state_signature_verified}"
            if result.ephemeral_pubkey_hex else ""
        )
        print(
            f"Verified {result.hwmodel} ({result.token_type}) {result.image_digest} [{pin_note}] "
            f"peer={result.peer_pubkey_hex}{eph_note}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
