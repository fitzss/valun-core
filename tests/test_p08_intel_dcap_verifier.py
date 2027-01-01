"""P0-8 Part 2: Offline zero-third-party-dep Intel TDX DCAP v4 & PCK verifier tests."""

from __future__ import annotations

import ast
import base64
from contextlib import redirect_stdout
from datetime import datetime, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import socket
import struct
import sys
from threading import Thread
import time
from typing import Any
from unittest.mock import patch
import urllib.request
from urllib.parse import urlsplit

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from enclave import tee_attestation as tee
from enclave import verify_attestation as verify
from valun_core.pq_hybrid_envelope import derive_hybrid_keypair_from_seed
from valun_core.schnorr import KeyPair, schnorr_sign

NOW = 1_800_000_000
CALLER_NONCE = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
BANK_KP = KeyPair.from_seed(b"p08-dcap-bank-persistent-seed-v1")
EPH_KP = KeyPair.from_seed(b"p08-dcap-ephemeral-ram-seed-v1")
OTHER_EPH_KP = KeyPair.from_seed(b"p08-dcap-ephemeral-other-seed-v1")
PQ_KP = derive_hybrid_keypair_from_seed(b"p08-dcap-pq-hybrid-seed-v1------")

# Deterministic P-256 test keys (TEST ONLY; never used in production)
ROOT_PRIV = 0x1111111111111111111111111111111111111111111111111111111111111101
INTER_PRIV = 0x2222222222222222222222222222222222222222222222222222222222222202
PCK_LEAF_PRIV = 0x3333333333333333333333333333333333333333333333333333333333333303
TCB_SIGN_PRIV = 0x4444444444444444444444444444444444444444444444444444444444444404
ATT_KEY_PRIV = 0x5555555555555555555555555555555555555555555555555555555555555505
ROGUE_PRIV = 0x6666666666666666666666666666666666666666666666666666666666666606

FMSPC_BYTES = bytes.fromhex("90c06f000000")
PCEID_BYTES = bytes.fromhex("0000")
PPID_BYTES = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
SGX_TCB_COMPS = (10, 10, 4, 4, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0)
PCESVN_VAL = 13
TEE_TCB_SVN = bytes([5, 1] + [0] * 14)

RELEASE_MANIFEST_PATH = REPO_ROOT / "enclave" / "RELEASE_MEASUREMENTS.json"
RELEASE_MANIFEST = json.loads(RELEASE_MANIFEST_PATH.read_text(encoding="utf-8"))
PINNED_MRTD = bytes.fromhex(RELEASE_MANIFEST["release"]["measurements"]["tdx_mrtd"])
PINNED_RTMR0 = bytes.fromhex(RELEASE_MANIFEST["release"]["measurements"]["rtmr0"])
PINNED_RTMR1 = bytes.fromhex(RELEASE_MANIFEST["release"]["measurements"]["rtmr1"])
PINNED_RTMR2 = bytes.fromhex(RELEASE_MANIFEST["release"]["measurements"]["rtmr2"])
PINNED_RTMR3 = bytes.fromhex(RELEASE_MANIFEST["release"]["measurements"]["rtmr3"])

QE_MRSIGNER = bytes.fromhex("8c4f5775d796503e96137f77c68a829a0056ac8ded70140b081b094490c57bff")
QE_ATTRIBUTES = bytes.fromhex("11000000000000000700000000000000")
QE_ISV_PROD_ID = 1
QE_ISV_SVN = 8


# ---------------------------------------------------------------------------
# Pure-stdlib deterministic ASN.1 DER builders for offline X.509/CRL fixtures
# ---------------------------------------------------------------------------


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _der_seq(*parts: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(parts))


def _der_set(*parts: bytes) -> bytes:
    return _der_tlv(0x31, b"".join(parts))


def _der_int(val: int) -> bytes:
    assert val >= 0
    if val == 0:
        raw = b"\x00"
    else:
        raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_enum(val: int) -> bytes:
    return _der_tlv(0x0A, bytes([val]))


def _der_octets(raw: bytes) -> bytes:
    return _der_tlv(0x04, raw)


def _der_bitstring(raw: bytes, unused: int = 0) -> bytes:
    return _der_tlv(0x03, bytes([unused]) + raw)


def _der_oid(dotted: str) -> bytes:
    arcs = [int(x) for x in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out.append(0)
        else:
            chunks = []
            while arc:
                chunks.append(arc & 0x7F)
                arc >>= 7
            chunks.reverse()
            for i, c in enumerate(chunks):
                out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return _der_tlv(0x06, bytes(out))


def _der_utc_time(ts: int) -> bytes:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    if 1950 <= dt.year <= 2049:
        return _der_tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return _der_tlv(0x18, dt.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def _der_name_cn(cn: str) -> bytes:
    atv = _der_seq(_der_oid("2.5.4.3"), _der_tlv(0x0C, cn.encode("utf-8")))
    return _der_seq(_der_set(atv))


def _der_spki_p256(priv_int: int) -> bytes:
    pub64 = tee.p256_public_key_from_private(priv_int)
    alg = _der_seq(_der_oid("1.2.840.10045.2.1"), _der_oid("1.2.840.10045.3.1.7"))
    return _der_seq(alg, _der_bitstring(b"\x04" + pub64))


def _der_ext(oid: str, value_der: bytes, *, critical: bool = False) -> bytes:
    parts = [_der_oid(oid)]
    if critical:
        parts.append(_der_tlv(0x01, b"\xff"))
    parts.append(_der_octets(value_der))
    return _der_seq(*parts)


def _der_basic_constraints(*, is_ca: bool, path_len: int | None = None) -> bytes:
    parts = []
    if is_ca:
        parts.append(_der_tlv(0x01, b"\xff"))
        if path_len is not None:
            parts.append(_der_int(path_len))
    return _der_seq(*parts)


def _der_key_usage(*, digital_signature: bool = False, key_cert_sign: bool = False, crl_sign: bool = False) -> bytes:
    bits = 0
    if digital_signature:
        bits |= 0x80
    if key_cert_sign:
        bits |= 0x04
    if crl_sign:
        bits |= 0x02
    if bits == 0:
        return _der_bitstring(b"", 0)
    unused = 0
    tmp = bits
    while (tmp & 1) == 0 and unused < 7:
        unused += 1
        tmp >>= 1
    return _der_bitstring(bytes([bits]), unused)


def _der_sgx_pck_ext(
    *,
    ppid: bytes = PPID_BYTES,
    sgx_comps: tuple[int, ...] = SGX_TCB_COMPS,
    pce_svn: int = PCESVN_VAL,
    cpusvn: bytes | None = None,
    pce_id: bytes = PCEID_BYTES,
    fmspc: bytes = FMSPC_BYTES,
    sgx_type: int = 1,
) -> bytes:
    if cpusvn is None:
        cpusvn = bytes(sgx_comps)
    tcb_entries = [
        _der_seq(_der_oid(f"1.2.840.113741.1.13.1.2.{idx}"), _der_int(val))
        for idx, val in enumerate(sgx_comps, start=1)
    ]
    tcb_entries.append(_der_seq(_der_oid("1.2.840.113741.1.13.1.2.17"), _der_int(pce_svn)))
    tcb_entries.append(_der_seq(_der_oid("1.2.840.113741.1.13.1.2.18"), _der_octets(cpusvn)))
    return _der_seq(
        _der_seq(_der_oid("1.2.840.113741.1.13.1.1"), _der_octets(ppid)),
        _der_seq(_der_oid("1.2.840.113741.1.13.1.2"), _der_seq(*tcb_entries)),
        _der_seq(_der_oid("1.2.840.113741.1.13.1.3"), _der_octets(pce_id)),
        _der_seq(_der_oid("1.2.840.113741.1.13.1.4"), _der_octets(fmspc)),
        _der_seq(_der_oid("1.2.840.113741.1.13.1.5"), _der_enum(sgx_type)),
    )


def _to_pem(der: bytes, label: str) -> bytes:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return (f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n").encode("ascii")


def _build_p256_cert_pem(
    *,
    subject_cn: str,
    issuer_cn: str,
    subject_priv: int,
    issuer_priv: int,
    serial: int,
    not_before: int,
    not_after: int,
    is_ca: bool,
    path_len: int | None = None,
    include_ku: bool = True,
    digital_signature: bool | None = None,
    key_cert_sign: bool | None = None,
    crl_sign: bool | None = None,
    sgx_pck_ext_der: bytes | None = None,
    extra_exts: tuple[bytes, ...] = (),
) -> bytes:
    sig_alg = _der_seq(_der_oid("1.2.840.10045.4.3.2"))
    exts = [
        _der_ext("2.5.29.19", _der_basic_constraints(is_ca=is_ca, path_len=path_len), critical=True),
    ]
    if include_ku:
        exts.append(
            _der_ext(
                "2.5.29.15",
                _der_key_usage(
                    digital_signature=(not is_ca) if digital_signature is None else digital_signature,
                    key_cert_sign=is_ca if key_cert_sign is None else key_cert_sign,
                    crl_sign=is_ca if crl_sign is None else crl_sign,
                ),
                critical=True,
            )
        )
    if sgx_pck_ext_der is not None:
        exts.append(_der_ext("1.2.840.113741.1.13.1", sgx_pck_ext_der, critical=False))
    exts.extend(extra_exts)

    tbs = _der_seq(
        _der_tlv(0xA0, _der_int(2)),  # v3
        _der_int(serial),
        sig_alg,
        _der_name_cn(issuer_cn),
        _der_seq(_der_utc_time(not_before), _der_utc_time(not_after)),
        _der_name_cn(subject_cn),
        _der_spki_p256(subject_priv),
        _der_tlv(0xA3, _der_seq(*exts)),
    )
    sig_der = tee.p256_ecdsa_sign_der(tbs, issuer_priv)
    cert_der = _der_seq(tbs, sig_alg, _der_bitstring(sig_der))
    return _to_pem(cert_der, "CERTIFICATE")


def _build_p256_crl_pem(
    *,
    issuer_cn: str,
    issuer_priv: int,
    this_update: int,
    next_update: int | None,
    revoked_serials: tuple[int, ...] = (),
) -> bytes:
    sig_alg = _der_seq(_der_oid("1.2.840.10045.4.3.2"))
    parts = [
        _der_int(1),  # v2
        sig_alg,
        _der_name_cn(issuer_cn),
        _der_utc_time(this_update),
    ]
    if next_update is not None:
        parts.append(_der_utc_time(next_update))
    if revoked_serials:
        entries = [_der_seq(_der_int(s), _der_utc_time(this_update - 60)) for s in revoked_serials]
        parts.append(_der_seq(*entries))
    tbs = _der_seq(*parts)
    sig_der = tee.p256_ecdsa_sign_der(tbs, issuer_priv)
    crl_der = _der_seq(tbs, sig_alg, _der_bitstring(sig_der))
    return _to_pem(crl_der, "X509 CRL")


def _iso_utc(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_signed_tcb_info_json(
    *,
    signing_priv: int = TCB_SIGN_PRIV,
    issue_ts: int = NOW - 86400,
    next_ts: int = NOW + 86400 * 30,
    fmspc: bytes = FMSPC_BYTES,
    pce_id: bytes = PCEID_BYTES,
    tcb_levels: list[dict[str, Any]] | None = None,
    tdx_module_identities: list[dict[str, Any]] | None = None,
    tcb_id: str = "TDX",
    version: int = 3,
    tdx_module_mrsigner: bytes = b"\x00" * 48,
) -> bytes:
    if tcb_levels is None:
        tcb_levels = [
            {
                "tcb": {
                    "sgxtcbcomponents": [{"svn": s} for s in SGX_TCB_COMPS],
                    "pcesvn": PCESVN_VAL,
                    "tdxtcbcomponents": [{"svn": b} for b in TEE_TCB_SVN],
                },
                "tcbDate": _iso_utc(NOW - 86400 * 7),
                "tcbStatus": "UpToDate",
            },
            {
                "tcb": {
                    "sgxtcbcomponents": [{"svn": max(0, s - 1)} for s in SGX_TCB_COMPS],
                    "pcesvn": PCESVN_VAL - 1,
                    "tdxtcbcomponents": [{"svn": max(0, b - 1)} for b in TEE_TCB_SVN],
                },
                "tcbDate": _iso_utc(NOW - 86400 * 90),
                "tcbStatus": "OutOfDate",
            },
            {
                "tcb": {
                    "sgxtcbcomponents": [{"svn": 0} for _ in range(16)],
                    "pcesvn": 1,
                    "tdxtcbcomponents": [{"svn": 0} for _ in range(16)],
                },
                "tcbDate": _iso_utc(NOW - 86400 * 365),
                "tcbStatus": "Revoked",
            },
        ]
    body: dict[str, Any] = {
        "id": tcb_id,
        "version": version,
        "issueDate": _iso_utc(issue_ts),
        "nextUpdate": _iso_utc(next_ts),
        "fmspc": fmspc.hex().upper(),
        "pceId": pce_id.hex().upper(),
        "tcbType": 0,
        "tcbEvaluationDataNumber": 19,
        "tdxModule": {
            "mrsigner": tdx_module_mrsigner.hex(),
            "attributes": "0000000000000000",
            "attributesMask": "ffffffffffffffff",
        },
        "tcbLevels": tcb_levels,
    }
    if tdx_module_identities is not None:
        body["tdxModuleIdentities"] = tdx_module_identities
    body_bytes = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig_hex = tee.p256_ecdsa_sign_raw(body_bytes, signing_priv).hex()
    return b'{"tcbInfo":' + body_bytes + b',"signature":"' + sig_hex.encode("ascii") + b'"}'


def _build_signed_qe_identity_json(
    *,
    signing_priv: int = TCB_SIGN_PRIV,
    issue_ts: int = NOW - 86400,
    next_ts: int = NOW + 86400 * 30,
    mrsigner: bytes = QE_MRSIGNER,
    isvprodid: int = QE_ISV_PROD_ID,
    tcb_levels: list[dict[str, Any]] | None = None,
) -> bytes:
    if tcb_levels is None:
        tcb_levels = [
            {"tcb": {"isvsvn": QE_ISV_SVN}, "tcbDate": _iso_utc(NOW - 86400 * 10), "tcbStatus": "UpToDate"},
            {"tcb": {"isvsvn": 4}, "tcbDate": _iso_utc(NOW - 86400 * 120), "tcbStatus": "OutOfDate"},
            {"tcb": {"isvsvn": 1}, "tcbDate": _iso_utc(NOW - 86400 * 365), "tcbStatus": "Revoked"},
        ]
    body = {
        "id": "TD_QE",
        "version": 2,
        "issueDate": _iso_utc(issue_ts),
        "nextUpdate": _iso_utc(next_ts),
        "tcbEvaluationDataNumber": 19,
        "miscselect": "00000000",
        "miscselectMask": "ffffffff",
        "attributes": QE_ATTRIBUTES.hex(),
        "attributesMask": "ffffffffffffffffffffffffffffffff",
        "mrsigner": mrsigner.hex(),
        "isvprodid": isvprodid,
        "tcbLevels": tcb_levels,
    }
    body_bytes = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig_hex = tee.p256_ecdsa_sign_raw(body_bytes, signing_priv).hex()
    return b'{"enclaveIdentity":' + body_bytes + b',"signature":"' + sig_hex.encode("ascii") + b'"}'


def _make_full_dcap_fixture(
    *,
    caller_nonce: bytes = CALLER_NONCE,
    peer_pubkey: bytes = BANK_KP.pubkey,
    ephemeral_pubkey: bytes = EPH_KP.pubkey,
    pq_hybrid_pubkey: bytes | None = None,
    ascii_hex_reportdata: bool = False,
    mrtd: bytes = PINNED_MRTD,
    rtmr0: bytes = PINNED_RTMR0,
    rtmr1: bytes = PINNED_RTMR1,
    rtmr2: bytes = PINNED_RTMR2,
    rtmr3: bytes = PINNED_RTMR3,
    tdattributes: int = 0,
    seamattributes: int = 0,
    tee_tcb_svn: bytes = TEE_TCB_SVN,
    version: int = 4,
    tee_type: int = tee.TDX_TEE_TYPE,
    att_key_type: int = tee.TDX_ATTESTATION_KEY_TYPE_ECDSA_P256,
    qe_vendor_id: bytes = tee.INTEL_QE_VENDOR_ID,
    qe_cert_data_type: int = tee.TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA,
    pck_cert_data_type: int = tee.TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN,
    qe_isv_svn: int = QE_ISV_SVN,
    qe_mrsigner: bytes = QE_MRSIGNER,
    qe_isv_prod_id: int = QE_ISV_PROD_ID,
    include_root_in_quote_chain: bool = True,
    root_crl_revoked: tuple[int, ...] = (),
    pck_crl_revoked: tuple[int, ...] = (),
    pck_leaf_not_after: int = NOW + 86400 * 90,
    pck_inter_not_after: int = NOW + 86400 * 365,
    root_not_after: int = NOW + 86400 * 3650,
    root_path_len: int | None = 1,
    pck_leaf_is_ca: bool = False,
    pck_leaf_include_sgx_ext: bool = True,
    pck_leaf_extra_exts: tuple[bytes, ...] = (),
    pck_inter_include_ku: bool = True,
    pck_chain_override: bytes | None = None,
    tcb_info_override: bytes | str | dict[str, Any] | None = None,
    qe_identity_override: bytes | str | dict[str, Any] | None = None,
    root_crl_override: bytes | None = None,
    pck_crl_override: bytes | None = None,
    tcb_signing_cert_override: bytes | None = None,
    reportdata_override: bytes | None = None,
    pck_leaf_signer_priv: int = PCK_LEAF_PRIV,
    att_signer_priv: int = ATT_KEY_PRIV,
) -> tuple[bytes, verify.TdxDcapCollateral, verify.TdxDcapPolicy]:
    root_pem = _build_p256_cert_pem(
        subject_cn="Intel SGX Root CA",
        issuer_cn="Intel SGX Root CA",
        subject_priv=ROOT_PRIV,
        issuer_priv=ROOT_PRIV,
        serial=1001,
        not_before=NOW - 86400 * 365,
        not_after=root_not_after,
        is_ca=True,
        path_len=root_path_len,
    )
    inter_pem = _build_p256_cert_pem(
        subject_cn="Intel SGX PCK Platform CA",
        issuer_cn="Intel SGX Root CA",
        subject_priv=INTER_PRIV,
        issuer_priv=ROOT_PRIV,
        serial=2001,
        not_before=NOW - 86400 * 180,
        not_after=pck_inter_not_after,
        is_ca=True,
        path_len=0,
        include_ku=pck_inter_include_ku,
    )
    leaf_pem = _build_p256_cert_pem(
        subject_cn="Intel SGX PCK Certificate",
        issuer_cn="Intel SGX PCK Platform CA",
        subject_priv=PCK_LEAF_PRIV,
        issuer_priv=INTER_PRIV,
        serial=3001,
        not_before=NOW - 86400 * 30,
        not_after=pck_leaf_not_after,
        is_ca=pck_leaf_is_ca,
        sgx_pck_ext_der=_der_sgx_pck_ext() if pck_leaf_include_sgx_ext else None,
        extra_exts=pck_leaf_extra_exts,
    )
    tcb_sign_pem = (
        tcb_signing_cert_override
        if tcb_signing_cert_override is not None
        else _build_p256_cert_pem(
            subject_cn="Intel SGX TCB Signing",
            issuer_cn="Intel SGX Root CA",
            subject_priv=TCB_SIGN_PRIV,
            issuer_priv=ROOT_PRIV,
            serial=4001,
            not_before=NOW - 86400 * 30,
            not_after=NOW + 86400 * 180,
            is_ca=False,
        )
    )
    root_crl = (
        root_crl_override
        if root_crl_override is not None
        else _build_p256_crl_pem(
            issuer_cn="Intel SGX Root CA",
            issuer_priv=ROOT_PRIV,
            this_update=NOW - 3600,
            next_update=NOW + 86400 * 30,
            revoked_serials=root_crl_revoked,
        )
    )
    pck_crl = (
        pck_crl_override
        if pck_crl_override is not None
        else _build_p256_crl_pem(
            issuer_cn="Intel SGX PCK Platform CA",
            issuer_priv=INTER_PRIV,
            this_update=NOW - 3600,
            next_update=NOW + 86400 * 30,
            revoked_serials=pck_crl_revoked,
        )
    )
    tcb_info = _build_signed_tcb_info_json() if tcb_info_override is None else tcb_info_override
    qe_identity = _build_signed_qe_identity_json() if qe_identity_override is None else qe_identity_override

    chain_pem = (
        pck_chain_override
        if pck_chain_override is not None
        else (leaf_pem + inter_pem + (root_pem if include_root_in_quote_chain else b""))
    )
    reportdata = (
        reportdata_override
        if reportdata_override is not None
        else tee.build_tdx_reportdata(
            caller_nonce,
            peer_pubkey,
            ephemeral_pubkey,
            pq_hybrid_pubkey=pq_hybrid_pubkey,
            ascii_hex=ascii_hex_reportdata,
        )
    )
    quote = tee.build_tdx_v4_quote_bytes(
        mrtd=mrtd,
        rtmr0=rtmr0,
        rtmr1=rtmr1,
        rtmr2=rtmr2,
        rtmr3=rtmr3,
        reportdata=reportdata,
        attestation_privkey=att_signer_priv,
        pck_leaf_privkey=pck_leaf_signer_priv,
        pck_cert_chain_pem=chain_pem,
        version=version,
        attestation_key_type=att_key_type,
        tee_type=tee_type,
        qe_vendor_id=qe_vendor_id,
        tee_tcb_svn=tee_tcb_svn,
        seamattributes=seamattributes,
        tdattributes=tdattributes,
        qe_mrsigner=qe_mrsigner,
        qe_attributes=QE_ATTRIBUTES,
        qe_isv_prod_id=qe_isv_prod_id,
        qe_isv_svn=qe_isv_svn,
        qe_cert_data_type=qe_cert_data_type,
        pck_cert_data_type=pck_cert_data_type,
    )
    collateral = verify.TdxDcapCollateral(
        intel_root_ca_pem=root_pem,
        pck_crl_pem=pck_crl,
        root_ca_crl_pem=root_crl,
        tcb_info_json=tcb_info,
        tcb_signing_cert_pem=tcb_sign_pem,
        qe_identity_json=qe_identity,
    )
    policy = verify.TdxDcapPolicy.from_release_measurements(
        RELEASE_MANIFEST_PATH,
        require_qe_identity=True,
    )
    return quote, collateral, policy


# ---------------------------------------------------------------------------
# 1. Zero-Third-Party-Dependency & Zero-Network Enforcement Tests
# ---------------------------------------------------------------------------


def test_enclave_dcap_modules_zero_third_party_top_level_imports() -> None:
    """enclave/tee_attestation.py and enclave/verify_attestation.py top-level imports must be stdlib only."""
    stdlib = set(sys.stdlib_module_names)
    local_allowed = {"tee_attestation", "enclave"}
    for rel in ("enclave/tee_attestation.py", "enclave/verify_attestation.py"):
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib or top in local_allowed, f"non-stdlib import {top!r} in {rel}"
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    assert top in stdlib or top in local_allowed, f"non-stdlib import {top!r} in {rel}"


def test_dcap_verifier_executes_strictly_offline_and_without_cryptography() -> None:
    """Full DCAP verification makes ZERO network calls and NEVER imports third-party cryptography."""
    quote, collateral, policy = _make_full_dcap_fixture()

    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network access is strictly forbidden during offline DCAP verification")

    with (
        patch.dict(sys.modules, {"cryptography": None, "cryptography.x509": None}),
        patch.object(socket, "create_connection", side_effect=_forbid_network),
        patch.object(urllib.request, "urlopen", side_effect=_forbid_network),
        patch.object(http.client.HTTPConnection, "connect", side_effect=_forbid_network),
        patch.object(http.client.HTTPSConnection, "connect", side_effect=_forbid_network),
    ):
        res = verify.verify_tdx_dcap_quote(
            quote,
            collateral=collateral,
            policy=policy,
            caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey,
            ephemeral_pubkey=EPH_KP.pubkey,
            now_ts=NOW,
        )
    assert res.ok is True
    assert res.quote_version == 4
    assert res.tee_type == 0x81
    assert res.pck_chain_verified is True
    assert res.crls_verified is True
    assert res.tcb_status == "UpToDate"
    assert res.qe_tcb_status == "UpToDate"
    assert res.mrtd_hex == PINNED_MRTD.hex()
    assert res.rtmr0_hex == PINNED_RTMR0.hex()
    assert res.rtmr1_hex == PINNED_RTMR1.hex()
    assert res.rtmr2_hex == PINNED_RTMR2.hex()
    assert res.rtmr3_hex == PINNED_RTMR3.hex()
    assert res.fmspc_hex == FMSPC_BYTES.hex()
    assert res.binding_version == 2
    assert res.binding_hash == tee.compute_ephemeral_binding_hash(CALLER_NONCE, BANK_KP.pubkey, EPH_KP.pubkey)


# ---------------------------------------------------------------------------
# 2. Pure-Python NIST P-256 & RFC 6979 Official Test Vectors
# ---------------------------------------------------------------------------


def test_p256_ecdsa_matches_rfc6979_appendix_a25_vectors() -> None:
    """Verify exact RFC 6979 Appendix A.2.5 (NIST P-256 / SHA-256) pubkey, signature, and DER codec."""
    priv = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    expected_ux = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    expected_uy = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
    pub64 = tee.p256_public_key_from_private(priv)
    assert pub64 == expected_ux.to_bytes(32, "big") + expected_uy.to_bytes(32, "big")

    vectors = (
        (
            b"sample",
            0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
            0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
        ),
        (
            b"test",
            0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
            0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083,
        ),
    )
    for msg, exp_r, exp_s in vectors:
        sig_raw = tee.p256_ecdsa_sign_raw(msg, priv)
        assert sig_raw == exp_r.to_bytes(32, "big") + exp_s.to_bytes(32, "big")
        assert tee.p256_ecdsa_verify_raw(msg, sig_raw, pub64) is True
        assert tee.p256_ecdsa_verify_raw(msg + b"!", sig_raw, pub64) is False

        sig_der = tee.p256_ecdsa_sign_der(msg, priv)
        assert tee.decode_ecdsa_sig_der(sig_der) == (exp_r, exp_s)
        assert tee.p256_ecdsa_verify_der(msg, sig_der, pub64) is True
        assert tee.p256_ecdsa_verify_der(msg, sig_der + b"\x00", pub64) is False

    # Reject zero/out-of-range (r, s) and off-curve public keys
    assert tee.p256_ecdsa_verify_raw(b"sample", b"\x00" * 64, pub64) is False
    bad_pub = bytearray(pub64)
    bad_pub[-1] ^= 1
    assert tee.p256_ecdsa_verify_raw(b"sample", tee.p256_ecdsa_sign_raw(b"sample", priv), bytes(bad_pub)) is False


# ---------------------------------------------------------------------------
# 3. Positive Formats (base64, 2-cert chain, ascii_hex, valun-tee-bind/3)
# ---------------------------------------------------------------------------


def test_dcap_accepts_base64_two_cert_chain_ascii_hex_and_v3_pq_binding() -> None:
    # Base64 input + 2-cert chain (pinned root omitted from quote) + ascii_hex reportdata
    q_b64_raw, col, pol = _make_full_dcap_fixture(
        include_root_in_quote_chain=False,
        ascii_hex_reportdata=True,
    )
    q_b64 = base64.b64encode(q_b64_raw).decode("ascii")
    res = verify.verify_tdx_dcap_quote(
        q_b64,
        collateral=col,
        policy=pol,
        caller_nonce=CALLER_NONCE.hex(),
        peer_pubkey=BANK_KP.pubkey.hex(),
        ephemeral_pubkey=EPH_KP.pubkey.hex(),
        now_ts=NOW,
    )
    assert res.ok is True and res.pck_chain_verified is True

    # Strict reportdata_encoding="raw" must reject ascii_hex encoding
    with pytest.raises(verify.AttestationVerificationError) as err_enc:
        verify.verify_tdx_dcap_quote(
            q_b64,
            collateral=col,
            policy=verify.TdxDcapPolicy.from_release_measurements(
                RELEASE_MANIFEST_PATH, reportdata_encoding="raw"
            ),
            caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey,
            ephemeral_pubkey=EPH_KP.pubkey,
            now_ts=NOW,
        )
    assert err_enc.value.code == "E_DCAP_REPORTDATA"

    # valun-tee-bind/3 with PQ hybrid key + dict TCB Info input
    q_pq, col_pq, pol_pq = _make_full_dcap_fixture(pq_hybrid_pubkey=PQ_KP.composite_pubkey_bytes)
    tcb_dict = json.loads(col_pq.tcb_info_json)
    col_dict = verify.TdxDcapCollateral(
        intel_root_ca_pem=col_pq.intel_root_ca_pem,
        pck_crl_pem=col_pq.pck_crl_pem,
        root_ca_crl_pem=col_pq.root_ca_crl_pem,
        tcb_info_json=tcb_dict,
        tcb_signing_cert_pem=col_pq.tcb_signing_cert_pem,
        qe_identity_json=json.loads(col_pq.qe_identity_json),
    )
    res_pq = verify.verify_tdx_dcap_quote(
        q_pq,
        collateral=col_dict,
        policy=pol_pq,
        caller_nonce=CALLER_NONCE,
        peer_pubkey=BANK_KP.pubkey,
        ephemeral_pubkey=EPH_KP.pubkey,
        pq_hybrid_pubkey=PQ_KP.composite_pubkey_bytes,
        now_ts=NOW,
    )
    assert res_pq.ok is True and res_pq.binding_version == 3
    assert res_pq.binding_hash == tee.compute_pq_binding_hash(
        CALLER_NONCE, BANK_KP.pubkey, EPH_KP.pubkey, PQ_KP.composite_pubkey_bytes
    )


# ---------------------------------------------------------------------------
# 4. Header & Structural Fail-Closed Checks (TEE Type, Version, Truncation)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "expected_code"),
    [
        ({"tee_type": tee.SGX_TEE_TYPE}, "E_DCAP_TEE_TYPE"),
        ({"tee_type": 0x00000082}, "E_DCAP_TEE_TYPE"),
        ({"tee_type": 0xFFFFFFFF}, "E_DCAP_TEE_TYPE"),
        ({"version": 3}, "E_DCAP_QUOTE_VERSION"),
        ({"version": 5}, "E_DCAP_QUOTE_VERSION"),
        ({"att_key_type": 3}, "E_DCAP_KEY_TYPE"),
        ({"qe_vendor_id": b"\xff" * 16}, "E_DCAP_QE_VENDOR"),
        ({"qe_cert_data_type": 5}, "E_DCAP_CERT_DATA"),
        ({"pck_cert_data_type": 4}, "E_DCAP_CERT_DATA"),
    ],
)
def test_dcap_rejects_wrong_header_or_cert_data_types(kwargs: dict[str, Any], expected_code: str) -> None:
    quote, collateral, policy = _make_full_dcap_fixture(**kwargs)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            quote,
            collateral=collateral,
            policy=policy,
            caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey,
            ephemeral_pubkey=EPH_KP.pubkey,
            now_ts=NOW,
        )
    assert err.value.code == expected_code


def test_dcap_rejects_short_sgx_quote_and_structural_corruption() -> None:
    quote, collateral, policy = _make_full_dcap_fixture()
    # Authentic shorter SGX-sized header (tee_type=0x00000000, 384B body) still fails with E_DCAP_TEE_TYPE
    sgx_short = struct.pack("<HHIHH", 4, 2, 0x00000000, 0, 0) + tee.INTEL_QE_VENDOR_ID + (b"\x00" * 20) + (b"\x00" * 384)
    with pytest.raises(verify.AttestationVerificationError) as err_sgx:
        verify.verify_tdx_dcap_quote(
            sgx_short,
            collateral=collateral,
            policy=policy,
            caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey,
            ephemeral_pubkey=EPH_KP.pubkey,
            now_ts=NOW,
        )
    assert err_sgx.value.code == "E_DCAP_TEE_TYPE"

    # Trailing garbage byte, truncation, and invalid base64 fail with E_DCAP_QUOTE_FORMAT
    for bad_quote in (quote + b"\x00", quote[:-1], quote[:47], quote[:635], "not!valid!base64"):
        with pytest.raises(verify.AttestationVerificationError) as err:
            verify.verify_tdx_dcap_quote(
                bad_quote,
                collateral=collateral,
                policy=policy,
                caller_nonce=CALLER_NONCE,
                peer_pubkey=BANK_KP.pubkey,
                ephemeral_pubkey=EPH_KP.pubkey,
                now_ts=NOW,
            )
        assert err.value.code == "E_DCAP_QUOTE_FORMAT"


# ---------------------------------------------------------------------------
# 5. Tampered MRTD, RTMR0-3, Security Attributes & ReportData Binding
# ---------------------------------------------------------------------------


def test_dcap_fails_closed_on_tampered_mrtd_and_each_rtmr() -> None:
    def _flip_first(buf: bytes) -> bytes:
        out = bytearray(buf)
        out[0] ^= 0x01
        return bytes(out)

    # Tampered MRTD (even validly re-signed by authentic hardware keys!) -> E_DCAP_MRTD_MISMATCH
    q_mrtd, col, pol = _make_full_dcap_fixture(mrtd=_flip_first(PINNED_MRTD))
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_mrtd, collateral=col, policy=pol, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_MRTD_MISMATCH"

    # Each RTMR0..3 tampered individually -> E_DCAP_RTMR_MISMATCH
    for idx, orig in enumerate((PINNED_RTMR0, PINNED_RTMR1, PINNED_RTMR2, PINNED_RTMR3)):
        q_r, col_r, pol_r = _make_full_dcap_fixture(**{f"rtmr{idx}": _flip_first(orig)})
        with pytest.raises(verify.AttestationVerificationError) as err:
            verify.verify_tdx_dcap_quote(
                q_r, collateral=col_r, policy=pol_r, caller_nonce=CALLER_NONCE,
                peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
            )
        assert err.value.code == "E_DCAP_RTMR_MISMATCH"

    # TD DEBUG bit set -> E_DCAP_TD_DEBUG
    q_dbg, col_d, pol_d = _make_full_dcap_fixture(tdattributes=0x01)
    with pytest.raises(verify.AttestationVerificationError) as err_dbg:
        verify.verify_tdx_dcap_quote(
            q_dbg, collateral=col_d, policy=pol_d, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err_dbg.value.code == "E_DCAP_TD_DEBUG"

    # Non-zero seamattributes -> E_DCAP_TD_ATTRIBUTES (bypassing tdxModule check via require_tcb_info=False)
    q_seam, col_s, _ = _make_full_dcap_fixture(seamattributes=1)
    pol_no_tcb = verify.TdxDcapPolicy.from_release_measurements(
        RELEASE_MANIFEST_PATH, require_tcb_info=False, require_qe_identity=False
    )
    col_no_tcb = verify.TdxDcapCollateral(
        intel_root_ca_pem=col_s.intel_root_ca_pem,
        pck_crl_pem=col_s.pck_crl_pem,
        root_ca_crl_pem=col_s.root_ca_crl_pem,
    )
    with pytest.raises(verify.AttestationVerificationError) as err_seam:
        verify.verify_tdx_dcap_quote(
            q_seam, collateral=col_no_tcb, policy=pol_no_tcb, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err_seam.value.code == "E_DCAP_TD_ATTRIBUTES"

    # Unpinned policy fails closed by default -> E_DCAP_POLICY
    q_ok, col_ok, _ = _make_full_dcap_fixture()
    with pytest.raises(verify.AttestationVerificationError) as err_pol:
        verify.verify_tdx_dcap_quote(
            q_ok, collateral=col_ok, policy=verify.TdxDcapPolicy(),
            caller_nonce=CALLER_NONCE, peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err_pol.value.code == "E_DCAP_POLICY"


def test_dcap_fails_closed_on_tampered_or_mismatched_reportdata() -> None:
    quote, collateral, policy = _make_full_dcap_fixture()

    # 1. Replayed/wrong caller nonce
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            quote, collateral=collateral, policy=policy, caller_nonce=b"\xff" * 32,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_REPORTDATA"

    # 2. Swapped ephemeral pubkey
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            quote, collateral=collateral, policy=policy, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=OTHER_EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_REPORTDATA"

    # 3. Reusing persistent bank key as ephemeral key -> E_EPHEMERAL_REUSE
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            quote, collateral=collateral, policy=policy, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=BANK_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_EPHEMERAL_REUSE"

    # 4. Missing ephemeral_pubkey (v1 downgrade attempt) -> E_DCAP_BINDING
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            quote, collateral=collateral, policy=policy, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=None, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_BINDING"

    # 5. Smuggling a non-zero trailing byte in reportdata[32:64] -> E_DCAP_REPORTDATA
    smuggled = bytearray(tee.build_tdx_reportdata(CALLER_NONCE, BANK_KP.pubkey, EPH_KP.pubkey))
    smuggled[63] = 0x01
    q_smug, col_smug, pol_smug = _make_full_dcap_fixture(reportdata_override=bytes(smuggled))
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_smug, collateral=col_smug, policy=pol_smug, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_REPORTDATA"

    # 6. Domain confusion: valun-tee-bind/1 hash in reportdata when v2 expected -> E_DCAP_REPORTDATA
    v1_rd = bytes.fromhex(tee.compute_binding_hash(CALLER_NONCE, BANK_KP.pubkey)) + (b"\x00" * 32)
    q_v1, col_v1, pol_v1 = _make_full_dcap_fixture(reportdata_override=v1_rd)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_v1, collateral=col_v1, policy=pol_v1, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_REPORTDATA"


# ---------------------------------------------------------------------------
# 6. ECDSA-P256 Hardware Signature Chain Tamper Tests
# ---------------------------------------------------------------------------


def test_dcap_fails_closed_on_forged_quote_or_qe_signatures() -> None:
    quote, collateral, policy = _make_full_dcap_fixture()

    # 1. Flip a byte inside TD Report MRTD without re-signing -> E_DCAP_QUOTE_SIG
    tampered_body = bytearray(quote)
    tampered_body[48 + 136] ^= 0x80
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            bytes(tampered_body), collateral=collateral, policy=policy, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_QUOTE_SIG"

    # 2. Flip a byte inside quote_signature -> E_DCAP_QUOTE_SIG
    tampered_qsig = bytearray(quote)
    tampered_qsig[636] ^= 0x01
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            bytes(tampered_qsig), collateral=collateral, policy=policy, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_QUOTE_SIG"

    # 3. Flip a byte inside qe_auth_data -> E_DCAP_QE_REPORTDATA
    parsed = tee.parse_tdx_quote_v4(quote)
    auth_offset = 636 + 134 + 384 + 64 + 2
    assert quote[auth_offset : auth_offset + len(parsed.signature_data.qe_auth_data)] == parsed.signature_data.qe_auth_data
    tampered_auth = bytearray(quote)
    tampered_auth[auth_offset] ^= 0x01
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            bytes(tampered_auth), collateral=collateral, policy=policy, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_QE_REPORTDATA"

    # 4. QE report signed by rogue key instead of PCK leaf -> E_DCAP_QE_SIG
    q_rogue_qe, col_r, pol_r = _make_full_dcap_fixture(pck_leaf_signer_priv=ROGUE_PRIV)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_rogue_qe, collateral=col_r, policy=pol_r, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_QE_SIG"


# ---------------------------------------------------------------------------
# 7. PCK X.509 Certificate Chain, CRL & Policy Revocation Checks
# ---------------------------------------------------------------------------


def test_dcap_pck_chain_rogue_ca_expiry_extensions_and_pathlen_checks() -> None:
    # 1. Rogue self-signed Root CA embedded in quote -> E_DCAP_PKI_ROOT
    rogue_root = _build_p256_cert_pem(
        subject_cn="Rogue Root CA", issuer_cn="Rogue Root CA",
        subject_priv=ROGUE_PRIV, issuer_priv=ROGUE_PRIV,
        serial=9001, not_before=NOW - 86400, not_after=NOW + 86400 * 365, is_ca=True, path_len=1,
    )
    rogue_inter = _build_p256_cert_pem(
        subject_cn="Rogue PCK CA", issuer_cn="Rogue Root CA",
        subject_priv=INTER_PRIV, issuer_priv=ROGUE_PRIV,
        serial=9002, not_before=NOW - 86400, not_after=NOW + 86400 * 365, is_ca=True, path_len=0,
    )
    rogue_leaf = _build_p256_cert_pem(
        subject_cn="Rogue PCK Leaf", issuer_cn="Rogue PCK CA",
        subject_priv=PCK_LEAF_PRIV, issuer_priv=INTER_PRIV,
        serial=9003, not_before=NOW - 86400, not_after=NOW + 86400 * 90, is_ca=False,
        sgx_pck_ext_der=_der_sgx_pck_ext(),
    )
    q_rogue, col_rogue, pol_rogue = _make_full_dcap_fixture(
        pck_chain_override=rogue_leaf + rogue_inter + rogue_root
    )
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_rogue, collateral=col_rogue, policy=pol_rogue, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_PKI_ROOT"

    # 2. Expired PCK Leaf cert -> E_DCAP_CERT_EXPIRED
    q_exp, col_exp, pol_exp = _make_full_dcap_fixture(pck_leaf_not_after=NOW - 3600)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_exp, collateral=col_exp, policy=pol_exp, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_CERT_EXPIRED"

    # 3. PCK Leaf missing Intel SGX PCK Extension -> E_DCAP_PCK_EXT
    q_no_ext, col_ne, pol_ne = _make_full_dcap_fixture(pck_leaf_include_sgx_ext=False)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_no_ext, collateral=col_ne, policy=pol_ne, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_PCK_EXT"

    # 4. PCK Leaf with CA=True -> E_DCAP_PKI_CHAIN
    q_ca_leaf, col_cl, pol_cl = _make_full_dcap_fixture(pck_leaf_is_ca=True)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_ca_leaf, collateral=col_cl, policy=pol_cl, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_PKI_CHAIN"

    # 5. Root CA pathLenConstraint=0 violated by intermediate CA -> E_DCAP_PKI_CHAIN
    q_pl, col_pl, pol_pl = _make_full_dcap_fixture(root_path_len=0)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_pl, collateral=col_pl, policy=pol_pl, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_PKI_CHAIN"

    # 6. Intermediate CA missing mandatory KeyUsage(keyCertSign) -> E_DCAP_PKI_CHAIN
    q_noku, col_noku, pol_noku = _make_full_dcap_fixture(pck_inter_include_ku=False)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_noku, collateral=col_noku, policy=pol_noku, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_PKI_CHAIN"

    # 7. Unrecognized critical X.509 extension on PCK leaf -> E_DCAP_PKI_CHAIN
    unknown_crit_ext = _der_ext("1.3.6.1.4.1.99999.1.77", _der_octets(b"critical-unknown"), critical=True)
    q_crit, col_crit, pol_crit = _make_full_dcap_fixture(pck_leaf_extra_exts=(unknown_crit_ext,))
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_crit, collateral=col_crit, policy=pol_crit, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_PKI_CHAIN"

    # 8. Extra 4th intermediate CA injected in PCK chain (CRL-bypass attempt) -> E_DCAP_PKI_CHAIN
    root_pem_ok = _build_p256_cert_pem(
        subject_cn="Intel SGX Root CA", issuer_cn="Intel SGX Root CA",
        subject_priv=ROOT_PRIV, issuer_priv=ROOT_PRIV,
        serial=1001, not_before=NOW - 86400 * 365, not_after=NOW + 86400 * 3650, is_ca=True, path_len=2,
    )
    inter1_pem = _build_p256_cert_pem(
        subject_cn="Intel SGX PCK Platform CA", issuer_cn="Intel SGX Root CA",
        subject_priv=INTER_PRIV, issuer_priv=ROOT_PRIV,
        serial=2001, not_before=NOW - 86400 * 180, not_after=NOW + 86400 * 365, is_ca=True, path_len=1,
    )
    sub_ca_pem = _build_p256_cert_pem(
        subject_cn="Extra Sub CA", issuer_cn="Intel SGX PCK Platform CA",
        subject_priv=ROGUE_PRIV, issuer_priv=INTER_PRIV,
        serial=2501, not_before=NOW - 86400 * 90, not_after=NOW + 86400 * 180, is_ca=True, path_len=0,
    )
    sub_leaf_pem = _build_p256_cert_pem(
        subject_cn="Intel SGX PCK Certificate", issuer_cn="Extra Sub CA",
        subject_priv=PCK_LEAF_PRIV, issuer_priv=ROGUE_PRIV,
        serial=3001, not_before=NOW - 86400 * 30, not_after=NOW + 86400 * 90, is_ca=False,
        sgx_pck_ext_der=_der_sgx_pck_ext(),
    )
    q_4tier, col_4tier, pol_4tier = _make_full_dcap_fixture(
        root_path_len=2,
        pck_chain_override=sub_leaf_pem + sub_ca_pem + inter1_pem + root_pem_ok,
    )
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_4tier, collateral=col_4tier, policy=pol_4tier, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_PKI_CHAIN"

    # 9. Trailing NUL byte in Intel QGL PEM chain passes, whereas trailing non-NUL junk fails closed
    q_base, col_base, pol_base = _make_full_dcap_fixture()
    parsed_base = tee.parse_tdx_quote_v4(q_base)
    q_nul, col_nul, pol_nul = _make_full_dcap_fixture(
        pck_chain_override=parsed_base.signature_data.pck_cert_chain_pem + b"\x00"
    )
    assert verify.verify_tdx_dcap_quote(
        q_nul, collateral=col_nul, policy=pol_nul, caller_nonce=CALLER_NONCE,
        peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
    ).ok is True

    q_junk, col_junk, pol_junk = _make_full_dcap_fixture(
        pck_chain_override=parsed_base.signature_data.pck_cert_chain_pem + b"JUNK"
    )
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_junk, collateral=col_junk, policy=pol_junk, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_PKI_CHAIN"


def test_dcap_crl_and_policy_revocation_checks() -> None:
    # 1. PCK Leaf serial (3001) revoked on PCK CA CRL -> E_DCAP_CERT_REVOKED
    q1, col1, pol1 = _make_full_dcap_fixture(pck_crl_revoked=(3001,))
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q1, collateral=col1, policy=pol1, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_CERT_REVOKED"

    # 2. PCK Intermediate CA serial (2001) revoked on Root CA CRL -> E_DCAP_CERT_REVOKED
    q2, col2, pol2 = _make_full_dcap_fixture(root_crl_revoked=(2001,))
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q2, collateral=col2, policy=pol2, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_CERT_REVOKED"

    # 3. TCB Signing Cert serial (4001) revoked on Root CA CRL -> E_DCAP_CERT_REVOKED
    q3, col3, pol3 = _make_full_dcap_fixture(root_crl_revoked=(4001,))
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q3, collateral=col3, policy=pol3, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_CERT_REVOKED"

    # 4. Expired PCK CRL -> E_DCAP_CRL_EXPIRED
    expired_crl = _build_p256_crl_pem(
        issuer_cn="Intel SGX PCK Platform CA",
        issuer_priv=INTER_PRIV,
        this_update=NOW - 86400 * 60,
        next_update=NOW - 3600,
    )
    q4, col4, pol4 = _make_full_dcap_fixture(pck_crl_override=expired_crl)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q4, collateral=col4, policy=pol4, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_CRL_EXPIRED"

    # 5. Forged PCK CRL signed by rogue key -> E_DCAP_CRL_SIG
    forged_crl = _build_p256_crl_pem(
        issuer_cn="Intel SGX PCK Platform CA",
        issuer_priv=ROGUE_PRIV,
        this_update=NOW - 3600,
        next_update=NOW + 86400,
    )
    q5, col5, pol5 = _make_full_dcap_fixture(pck_crl_override=forged_crl)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q5, collateral=col5, policy=pol5, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_CRL_SIG"

    # 6. Missing CRL when require_crls=True -> E_DCAP_CRL_MISSING
    q6, col6, pol6 = _make_full_dcap_fixture()
    col6_no_crl = verify.TdxDcapCollateral(
        intel_root_ca_pem=col6.intel_root_ca_pem,
        pck_crl_pem=None,
        root_ca_crl_pem=col6.root_ca_crl_pem,
        tcb_info_json=col6.tcb_info_json,
        tcb_signing_cert_pem=col6.tcb_signing_cert_pem,
        qe_identity_json=col6.qe_identity_json,
    )
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q6, collateral=col6_no_crl, policy=pol6, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_CRL_MISSING"

    # 7. Policy revoked_fmspcs denylist -> E_DCAP_TCB_REVOKED
    pol_rev_fmspc = verify.TdxDcapPolicy.from_release_measurements(
        RELEASE_MANIFEST_PATH, revoked_fmspcs=frozenset({FMSPC_BYTES.hex()})
    )
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q6, collateral=col6, policy=pol_rev_fmspc, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_TCB_REVOKED"


# ---------------------------------------------------------------------------
# 8. TCB Info v3 & QE Identity v2 Policy / Expiry / Revocation Tests
# ---------------------------------------------------------------------------


def test_dcap_tcb_policy_expiry_revocation_and_qe_identity_checks() -> None:
    # 1. Expired TCB Info -> E_DCAP_TCB_EXPIRED
    expired_tcb = _build_signed_tcb_info_json(issue_ts=NOW - 86400 * 60, next_ts=NOW - 120)
    q1, col1, pol1 = _make_full_dcap_fixture(tcb_info_override=expired_tcb)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q1, collateral=col1, policy=pol1, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_TCB_EXPIRED"

    # 2. Revoked TCB level matched by downgraded tee_tcb_svn -> E_DCAP_TCB_REVOKED
    q_rev, col_rev, pol_rev = _make_full_dcap_fixture(tee_tcb_svn=bytes([0, 0] + [0] * 14))
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_rev, collateral=col_rev, policy=pol_rev, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_TCB_REVOKED"

    # 3. OutOfDate TCB level rejected by default strict policy -> E_DCAP_TCB_STATUS
    q_ood, col_ood, pol_ood = _make_full_dcap_fixture(tee_tcb_svn=bytes([4, 1] + [0] * 14))
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_ood, collateral=col_ood, policy=pol_ood, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_TCB_STATUS"

    # 4. SWHardeningNeeded rejected by default, accepted ONLY if explicitly allowed by policy
    swh_levels = [
        {
            "tcb": {
                "sgxtcbcomponents": [{"svn": s} for s in SGX_TCB_COMPS],
                "pcesvn": PCESVN_VAL,
                "tdxtcbcomponents": [{"svn": b} for b in TEE_TCB_SVN],
            },
            "tcbDate": _iso_utc(NOW - 86400),
            "tcbStatus": "SWHardeningNeeded",
        }
    ]
    q_swh, col_swh, pol_swh = _make_full_dcap_fixture(
        tcb_info_override=_build_signed_tcb_info_json(tcb_levels=swh_levels)
    )
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_swh, collateral=col_swh, policy=pol_swh, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_TCB_STATUS"
    pol_allow_swh = verify.TdxDcapPolicy.from_release_measurements(
        RELEASE_MANIFEST_PATH,
        allowed_tcb_statuses=frozenset({"UpToDate", "SWHardeningNeeded"}),
        require_qe_identity=True,
    )
    res_swh = verify.verify_tdx_dcap_quote(
        q_swh, collateral=col_swh, policy=pol_allow_swh, caller_nonce=CALLER_NONCE,
        peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
    )
    assert res_swh.ok is True and res_swh.tcb_status == "SWHardeningNeeded"

    # 5. Tampered TCB Info JSON breaks signature -> E_DCAP_TCB_SIG
    tampered_tcb = _build_signed_tcb_info_json().replace(b'"tcbEvaluationDataNumber":19', b'"tcbEvaluationDataNumber":20')
    q_tsig, col_tsig, pol_tsig = _make_full_dcap_fixture(tcb_info_override=tampered_tcb)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_tsig, collateral=col_tsig, policy=pol_tsig, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_TCB_SIG"

    # 6. TCB Info FMSPC mismatch -> E_DCAP_TCB_FMSPC_MISMATCH
    wrong_fmspc_tcb = _build_signed_tcb_info_json(fmspc=bytes.fromhex("aabbccddeeff"))
    q_fm, col_fm, pol_fm = _make_full_dcap_fixture(tcb_info_override=wrong_fmspc_tcb)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_fm, collateral=col_fm, policy=pol_fm, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_TCB_FMSPC_MISMATCH"

    # 7. TDX module identity revoked ISVSVN -> E_DCAP_TCB_REVOKED
    mod_ids = [
        {
            "id": "TDX_01",
            "mrsigner": ("00" * 48),
            "attributes": "0000000000000000",
            "attributesMask": "ffffffffffffffff",
            "tcbLevels": [
                {"tcb": {"isvsvn": 6}, "tcbDate": _iso_utc(NOW - 86400), "tcbStatus": "UpToDate"},
                {"tcb": {"isvsvn": 1}, "tcbDate": _iso_utc(NOW - 86400 * 60), "tcbStatus": "Revoked"},
            ],
        }
    ]
    q_mod, col_mod, pol_mod = _make_full_dcap_fixture(
        tcb_info_override=_build_signed_tcb_info_json(tdx_module_identities=mod_ids)
    )
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_mod, collateral=col_mod, policy=pol_mod, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_TCB_REVOKED"

    # 8. Revoked QE ISVSVN -> E_DCAP_QE_REVOKED; expired QE Identity -> E_DCAP_QE_IDENTITY_EXPIRED
    q_qer, col_qer, pol_qer = _make_full_dcap_fixture(qe_isv_svn=2)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_qer, collateral=col_qer, policy=pol_qer, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_QE_REVOKED"

    exp_qe_id = _build_signed_qe_identity_json(issue_ts=NOW - 86400 * 60, next_ts=NOW - 120)
    q_qee, col_qee, pol_qee = _make_full_dcap_fixture(qe_identity_override=exp_qe_id)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_qee, collateral=col_qee, policy=pol_qee, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_QE_IDENTITY_EXPIRED"

    # 9. Wrong QE mrsigner -> E_DCAP_QE_IDENTITY_MISMATCH
    q_qem, col_qem, pol_qem = _make_full_dcap_fixture(qe_mrsigner=b"\x99" * 32)
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_tdx_dcap_quote(
            q_qem, collateral=col_qem, policy=pol_qem, caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey, ephemeral_pubkey=EPH_KP.pubkey, now_ts=NOW,
        )
    assert err.value.code == "E_DCAP_QE_IDENTITY_MISMATCH"


# ---------------------------------------------------------------------------
# 9. Missing DCAP Quote, Integrated Token + Remote + CLI Verification Tests
# ---------------------------------------------------------------------------


def test_missing_dcap_quote_fails_closed_when_required() -> None:
    from tests.test_tee_attestation import CLAIMS, DIGEST, JWKS, sign as sign_jwt

    _, collateral, policy = _make_full_dcap_fixture()

    # 1. Standalone verify_tdx_dcap_quote(None / b"") -> E_DCAP_MISSING
    for missing in (None, b"", ""):
        with pytest.raises(verify.AttestationVerificationError) as err:
            verify.verify_tdx_dcap_quote(
                missing,
                collateral=collateral,
                policy=policy,
                caller_nonce=CALLER_NONCE,
                peer_pubkey=BANK_KP.pubkey,
                ephemeral_pubkey=EPH_KP.pubkey,
                now_ts=NOW,
            )
        assert err.value.code == "E_DCAP_MISSING"

    # 2. Integrated verify_attestation_token(..., require_dcap=True, dcap_quote=None) -> E_DCAP_MISSING
    bound = tee.compute_ephemeral_binding_hash(CALLER_NONCE, BANK_KP.pubkey, EPH_KP.pubkey)
    jwt_tok = sign_jwt({**CLAIMS, "eat_nonce": [bound]})
    with pytest.raises(verify.AttestationVerificationError) as err:
        verify.verify_attestation_token(
            jwt_tok,
            expected_digest=DIGEST,
            caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey,
            ephemeral_pubkey=EPH_KP.pubkey,
            jwks=JWKS,
            now_ts=NOW,
            dcap_quote=None,
            dcap_collateral=collateral,
            dcap_policy=policy,
            require_dcap=True,
        )
    assert err.value.code == "E_DCAP_MISSING"

    # 3. Integrated verify_attestation_token succeeds when valid DCAP quote is supplied
    quote, collateral, policy = _make_full_dcap_fixture()
    res = verify.verify_attestation_token(
        jwt_tok,
        expected_digest=DIGEST,
        caller_nonce=CALLER_NONCE,
        peer_pubkey=BANK_KP.pubkey,
        ephemeral_pubkey=EPH_KP.pubkey,
        jwks=JWKS,
        now_ts=NOW,
        dcap_quote=quote,
        dcap_collateral=collateral,
        dcap_policy=policy,
        require_dcap=True,
    )
    assert res.ok is True
    assert res.dcap_verified is True
    assert res.dcap_mrtd_hex == PINNED_MRTD.hex()
    assert res.dcap_tcb_status == "UpToDate"
    assert res.dcap_fmspc_hex == FMSPC_BYTES.hex()

    # 4. Integrated verify_attestation_token fails closed if DCAP quote has tampered MRTD
    bad_mrtd = bytearray(PINNED_MRTD)
    bad_mrtd[0] ^= 1
    bad_quote, _, _ = _make_full_dcap_fixture(mrtd=bytes(bad_mrtd))
    with pytest.raises(verify.AttestationVerificationError) as err_bad:
        verify.verify_attestation_token(
            jwt_tok,
            expected_digest=DIGEST,
            caller_nonce=CALLER_NONCE,
            peer_pubkey=BANK_KP.pubkey,
            ephemeral_pubkey=EPH_KP.pubkey,
            jwks=JWKS,
            now_ts=NOW,
            dcap_quote=bad_quote,
            dcap_collateral=collateral,
            dcap_policy=policy,
            require_dcap=True,
        )
    assert err_bad.value.code == "E_DCAP_MRTD_MISMATCH"


def test_remote_enclave_and_bank_attestation_query_with_required_dcap() -> None:
    """Loopback 127.0.0.1 HTTP test: verify_remote_enclave(..., require_dcap=True) verifies or fails closed."""
    from tests.test_tee_attestation import CLAIMS, DIGEST, JWKS, sign as sign_jwt

    _, collateral, policy = _make_full_dcap_fixture()
    state_root = "cc" * 33
    omit_dcap = {"flag": False}

    def _dcap_quote_provider(reportdata: bytes) -> bytes:
        q, _, _ = _make_full_dcap_fixture(reportdata_override=reportdata)
        return q

    def _launcher(audience: str, nonces: list[str], **_kwargs: Any) -> str:
        now = int(time.time())
        return sign_jwt({**CLAIMS, "aud": audience, "eat_nonce": nonces, "iat": now - 10, "exp": now + 300})

    def _eph_sign(msg: bytes) -> bytes:
        return schnorr_sign(msg, EPH_KP.secret_bytes, EPH_KP.pubkey)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path == "/bank/attestation":
                status, body = tee.handle_bank_attestation_query(
                    parsed.query,
                    BANK_KP.pubkey,
                    audience=CLAIMS["aud"],
                    ephemeral_pubkey=EPH_KP.pubkey,
                    ephemeral_sign_fn=_eph_sign,
                    state_root_hex=state_root,
                    default_include_pki=False,
                    dcap_quote_fn=None if omit_dcap["flag"] else _dcap_quote_provider,
                )
            elif parsed.path == "/valun/p2p/card.json":
                status, body = 200, {"bank_pubkey": BANK_KP.pubkey.hex()}
            elif parsed.path == "/health":
                status, body = 200, {
                    "avl_digest_hex": state_root,
                    "tee_ephemeral_pubkey": EPH_KP.pubkey.hex(),
                }
            else:
                self.send_error(404)
                return
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with (
        HTTPServer(("127.0.0.1", 0), Handler) as server,
        patch.object(tee, "is_confidential_space_socket_available", return_value=True),
        patch.object(tee, "request_tee_token", side_effect=_launcher),
        patch.object(verify.time, "time", return_value=NOW),
    ):
        thread = Thread(target=server.serve_forever, args=(0.005,), daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{server.server_port}"
            # Positive: remote enclave serves fresh DCAP quote bound to caller challenge
            res = verify.verify_remote_enclave(
                base_url,
                expected_digest=DIGEST,
                expected_pubkey=BANK_KP.pubkey.hex(),
                jwks=JWKS,
                require_pq_binding=False,
                dcap_collateral=collateral,
                dcap_policy=policy,
                require_dcap=True,
                timeout=3.0,
            )
            assert res.ok is True and res.dcap_verified is True and res.dcap_mrtd_hex == PINNED_MRTD.hex()

            # Negative: enclave omits DCAP quote while require_dcap=True -> E_DCAP_MISSING
            omit_dcap["flag"] = True
            with pytest.raises(verify.AttestationVerificationError) as err_miss:
                verify.verify_remote_enclave(
                    base_url,
                    expected_digest=DIGEST,
                    expected_pubkey=BANK_KP.pubkey.hex(),
                    jwks=JWKS,
                    require_pq_binding=False,
                    dcap_collateral=collateral,
                    dcap_policy=policy,
                    require_dcap=True,
                    timeout=3.0,
                )
            assert err_miss.value.code == "E_DCAP_MISSING"
        finally:
            server.shutdown()
            thread.join()


def test_offline_cli_standalone_dcap_pass_and_tampered_mrtd_fail(tmp_path: Path) -> None:
    """Offline CLI verifies standalone TDX DCAP v4 quote files and fails closed on tampered MRTD."""
    quote, collateral, _ = _make_full_dcap_fixture()
    q_path = tmp_path / "tdx_quote.bin"
    root_path = tmp_path / "intel_root.pem"
    pck_crl_path = tmp_path / "pck.crl"
    root_crl_path = tmp_path / "root.crl"
    tcb_path = tmp_path / "tcb_info.json"
    tcb_cert_path = tmp_path / "tcb_sign.pem"
    qe_path = tmp_path / "qe_identity.json"

    q_path.write_bytes(quote)
    root_path.write_bytes(collateral.intel_root_ca_pem)
    assert collateral.pck_crl_pem and collateral.root_ca_crl_pem and collateral.tcb_signing_cert_pem
    assert isinstance(collateral.tcb_info_json, bytes) and isinstance(collateral.qe_identity_json, bytes)
    pck_crl_path.write_bytes(collateral.pck_crl_pem)
    root_crl_path.write_bytes(collateral.root_ca_crl_pem)
    tcb_path.write_bytes(collateral.tcb_info_json)
    tcb_cert_path.write_bytes(collateral.tcb_signing_cert_pem)
    qe_path.write_bytes(collateral.qe_identity_json)

    base_argv = [
        "--dcap-quote-file", str(q_path),
        "--dcap-root-ca-file", str(root_path),
        "--dcap-pck-crl-file", str(pck_crl_path),
        "--dcap-root-crl-file", str(root_crl_path),
        "--dcap-tcb-info-file", str(tcb_path),
        "--dcap-tcb-signing-cert-file", str(tcb_cert_path),
        "--dcap-qe-identity-file", str(qe_path),
        "--release-measurements-file", str(RELEASE_MANIFEST_PATH),
        "--nonce", CALLER_NONCE.hex(),
        "--pubkey", BANK_KP.pubkey.hex(),
        "--ephemeral-pubkey", EPH_KP.pubkey.hex(),
        "--json",
    ]
    out_ok = io.StringIO()
    with patch.object(verify.time, "time", return_value=NOW), redirect_stdout(out_ok):
        rc_ok = verify.main(base_argv)
    assert rc_ok == 0
    parsed_ok = json.loads(out_ok.getvalue())
    assert parsed_ok["ok"] is True
    assert parsed_ok["mrtd_hex"] == PINNED_MRTD.hex()
    assert parsed_ok["tcb_status"] == "UpToDate"

    # Tampered MRTD quote -> CLI exits 1 with E_DCAP_MRTD_MISMATCH
    bad_mrtd = bytearray(PINNED_MRTD)
    bad_mrtd[-1] ^= 0xFF
    bad_quote, _, _ = _make_full_dcap_fixture(mrtd=bytes(bad_mrtd))
    q_path.write_bytes(bad_quote)
    out_bad = io.StringIO()
    with patch.object(verify.time, "time", return_value=NOW), redirect_stdout(out_bad):
        rc_bad = verify.main(base_argv)
    assert rc_bad == 1
    parsed_bad = json.loads(out_bad.getvalue())
    assert parsed_bad["ok"] is False
    assert parsed_bad["error"] == "E_DCAP_MRTD_MISMATCH"
