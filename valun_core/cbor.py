"""Deterministic RFC 8949 CBOR, RFC 8785 JCS JSON, BLAKE2b-256 domain commitments, and typed 33-byte refs.

Rules enforced per ADR-001:
- Canonical RFC 8949 encoding (shortest integer forms, deterministic key sorting by encoded CBOR bytes,
  no indefinite-length items, floats strictly forbidden, duplicate map keys strictly rejected on decode).
- Domain-separated BLAKE2b-256: H_tag(x) = BLAKE2b256(UTF8(tag) || 0x00 || CBOR(x)).
- 33-byte typed references (0x01..0x06) preventing Ergo EIP-4 boxId == tokenId aliasing.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any


class CborError(ValueError):
    """Raised when CBOR input violates deterministic RFC 8949 rules."""


DEFAULT_MAX_JSON_DEPTH = 64
_JSON_DEPTH_TOKEN_RE = re.compile(r'[{}\[\]]|"(?:[^"\\]+|\\.)*(?:"|$)', re.DOTALL)


class JsonDepthError(ValueError):
    """Raised when JSON input or an object graph exceeds the maximum container nesting depth."""

    error_code = "E_JSON_DEPTH"


def check_json_depth(text: str, *, max_depth: int = DEFAULT_MAX_JSON_DEPTH) -> None:
    """Iteratively verify JSON container nesting depth does not exceed `max_depth`."""
    if max_depth < 1:
        raise ValueError("max_depth must be at least 1")
    depth = 0
    for match in _JSON_DEPTH_TOKEN_RE.finditer(text):
        ch = match.group(0)[0]
        if ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise JsonDepthError(f"JSON nesting depth exceeds maximum of {max_depth}")
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


class RefKind(IntEnum):
    """33-byte typed reference tags preventing EIP-4 boxId/tokenId aliasing (v03 §3)."""

    BOX = 0x01
    TRACKER = 0x02
    RESERVE = 0x03
    CHANNEL = 0x04
    ASSET = 0x05
    RECEIPT = 0x06


@dataclass(frozen=True, slots=True)
class TypedRef33:
    """Typed 33-byte reference: 1-byte RefKind prefix || 32-byte digest/id."""

    kind: RefKind
    raw_id: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.kind, RefKind):
            raise ValueError(f"invalid RefKind: {self.kind!r}")
        if not isinstance(self.raw_id, (bytes, bytearray)) or len(self.raw_id) != 32:
            raise ValueError("TypedRef33 raw_id must be exactly 32 bytes")
        if isinstance(self.raw_id, bytearray):
            object.__setattr__(self, "raw_id", bytes(self.raw_id))

    def to_bytes(self) -> bytes:
        return bytes([int(self.kind)]) + self.raw_id

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    @classmethod
    def from_bytes(cls, data: bytes, expected_kind: RefKind | None = None) -> TypedRef33:
        if len(data) != 33:
            raise ValueError(f"TypedRef33 must be 33 bytes, got {len(data)}")
        try:
            kind = RefKind(data[0])
        except ValueError as exc:
            raise ValueError(f"unknown TypedRef33 tag 0x{data[0]:02x}") from exc
        if expected_kind is not None and kind != expected_kind:
            raise ValueError(f"expected RefKind {expected_kind.name}, got {kind.name}")
        return cls(kind=kind, raw_id=data[1:])


def _encode_uint(major: int, value: int) -> bytes:
    if value < 0:
        raise CborError("negative value in _encode_uint")
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return bytes([prefix | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + value.to_bytes(4, "big")
    if value <= 0xFFFFFFFFFFFFFFFF:
        return bytes([prefix | 27]) + value.to_bytes(8, "big")
    raise CborError(f"integer {value} exceeds 64-bit CBOR range")


def cbor_encode(obj: Any) -> bytes:
    """Encode a Python value into deterministic RFC 8949 CBOR (floats forbidden)."""
    if obj is None:
        return b"\xf6"
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, float):
        raise CborError("floating-point values are strictly forbidden in Valun CBOR")
    if isinstance(obj, int):
        if obj >= 0:
            return _encode_uint(0, obj)
        return _encode_uint(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
        return _encode_uint(2, len(raw)) + raw
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _encode_uint(3, len(raw)) + raw
    if isinstance(obj, (list, tuple)):
        out = bytearray(_encode_uint(4, len(obj)))
        for item in obj:
            out.extend(cbor_encode(item))
        return bytes(out)
    if isinstance(obj, dict):
        # RFC 8949 §4.2.1 canonical map order: sort by encoded key byte string lexicographically
        encoded_pairs: list[tuple[bytes, bytes]] = []
        seen: set[bytes] = set()
        for k, v in obj.items():
            ek = cbor_encode(k)
            if ek in seen:
                raise CborError("duplicate encoded CBOR map key")
            seen.add(ek)
            encoded_pairs.append((ek, cbor_encode(v)))
        encoded_pairs.sort(key=lambda pair: pair[0])
        out = bytearray(_encode_uint(5, len(encoded_pairs)))
        for ek, ev in encoded_pairs:
            out.extend(ek)
            out.extend(ev)
        return bytes(out)
    if isinstance(obj, TypedRef33):
        return cbor_encode(obj.to_bytes())
    raise CborError(f"unsupported CBOR type: {type(obj).__name__}")


def _decode_uint(buf: memoryview, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(buf):
            raise CborError("truncated 1-byte CBOR uint")
        val = buf[pos]
        if val < 24:
            raise CborError("non-canonical 1-byte CBOR uint")
        return val, pos + 1
    if ai == 25:
        if pos + 2 > len(buf):
            raise CborError("truncated 2-byte CBOR uint")
        val = int.from_bytes(buf[pos : pos + 2], "big")
        if val <= 0xFF:
            raise CborError("non-canonical 2-byte CBOR uint")
        return val, pos + 2
    if ai == 26:
        if pos + 4 > len(buf):
            raise CborError("truncated 4-byte CBOR uint")
        val = int.from_bytes(buf[pos : pos + 4], "big")
        if val <= 0xFFFF:
            raise CborError("non-canonical 4-byte CBOR uint")
        return val, pos + 4
    if ai == 27:
        if pos + 8 > len(buf):
            raise CborError("truncated 8-byte CBOR uint")
        val = int.from_bytes(buf[pos : pos + 8], "big")
        if val <= 0xFFFFFFFF:
            raise CborError("non-canonical 8-byte CBOR uint")
        return val, pos + 8
    raise CborError(f"indefinite or invalid CBOR additional info: {ai}")


def _decode_at(buf: memoryview, pos: int, depth: int = 0) -> tuple[Any, int]:
    if depth > 64:
        raise CborError("CBOR nesting depth limit exceeded")
    if pos >= len(buf):
        raise CborError("unexpected EOF in CBOR stream")
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:
        return _decode_uint(buf, pos, ai)
    if major == 1:
        val, pos = _decode_uint(buf, pos, ai)
        return -1 - val, pos
    if major == 2:
        length, pos = _decode_uint(buf, pos, ai)
        if pos + length > len(buf):
            raise CborError("truncated CBOR byte string")
        return bytes(buf[pos : pos + length]), pos + length
    if major == 3:
        length, pos = _decode_uint(buf, pos, ai)
        if pos + length > len(buf):
            raise CborError("truncated CBOR text string")
        try:
            text = bytes(buf[pos : pos + length]).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CborError("invalid UTF-8 in CBOR text string") from exc
        return text, pos + length
    if major == 4:
        length, pos = _decode_uint(buf, pos, ai)
        arr = []
        for _ in range(length):
            item, pos = _decode_at(buf, pos, depth + 1)
            arr.append(item)
        return arr, pos
    if major == 5:
        length, pos = _decode_uint(buf, pos, ai)
        result: dict[Any, Any] = {}
        prev_key_bytes: bytes | None = None
        for _ in range(length):
            key_start = pos
            key, pos = _decode_at(buf, pos, depth + 1)
            key_bytes = bytes(buf[key_start:pos])
            if isinstance(key, (list, dict)):
                raise CborError("unhashable composite CBOR map key")
            if prev_key_bytes is not None:
                if key_bytes == prev_key_bytes:
                    raise CborError("duplicate CBOR map key")
                if key_bytes < prev_key_bytes:
                    raise CborError("non-canonical CBOR map key ordering")
            prev_key_bytes = key_bytes
            val, pos = _decode_at(buf, pos, depth + 1)
            result[key] = val
        return result, pos
    if major == 6:
        raise CborError("CBOR semantic tags are forbidden in canonical Valun core profile")
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        raise CborError(f"floats and simple value ai={ai} are forbidden in Valun CBOR")
    raise CborError(f"unknown CBOR major type {major}")


def cbor_decode(data: bytes) -> Any:
    """Decode strictly deterministic RFC 8949 CBOR (rejects trailing bytes, floats, dup/unsorted keys)."""
    if not isinstance(data, (bytes, bytearray)):
        raise CborError("input must be bytes")
    view = memoryview(data)
    val, end = _decode_at(view, 0)
    if end != len(view):
        raise CborError(f"trailing {len(view) - end} bytes after CBOR value")
    return val


def blake2b256(data: bytes) -> bytes:
    """Compute standard 32-byte BLAKE2b-256 digest (matches ErgoScript blake2b256)."""
    return hashlib.blake2b(data, digest_size=32).digest()


def sha256(data: bytes) -> bytes:
    """Compute standard 32-byte SHA-256 digest (Lightning BOLT11/HTLC & MCP envelopes)."""
    return hashlib.sha256(data).digest()


def domain_hash_cbor(tag: str, obj: Any) -> bytes:
    """Domain-separated BLAKE2b-256 commitment: BLAKE2b256(UTF8(tag) || 0x00 || CBOR(obj))."""
    tag_bytes = tag.encode("utf-8")
    if b"\x00" in tag_bytes:
        raise ValueError("domain tag must not contain NUL byte")
    return blake2b256(tag_bytes + b"\x00" + cbor_encode(obj))


def _check_jcs_safe(obj: Any, *, max_depth: int = DEFAULT_MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in cur):
                raise CborError("lone UTF-16 surrogate forbidden in Valun JCS")
            continue
        if isinstance(cur, float):
            if math.isnan(cur) or math.isinf(cur):
                raise ValueError("NaN/Inf forbidden in JCS")
            raise ValueError("floats forbidden in Valun JCS envelopes; use integer atomic strings")
        if isinstance(cur, dict):
            if depth >= max_depth:
                raise JsonDepthError(f"JSON nesting depth exceeds maximum of {max_depth}")
            next_depth = depth + 1
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise ValueError("JCS object keys must be strings")
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in k):
                    raise CborError("lone UTF-16 surrogate forbidden in Valun JCS key")
                stack.append((v, next_depth))
        elif isinstance(cur, (list, tuple)):
            if depth >= max_depth:
                raise JsonDepthError(f"JSON nesting depth exceeds maximum of {max_depth}")
            next_depth = depth + 1
            for item in cur:
                stack.append((item, next_depth))


def jcs_encode(obj: Any, *, max_depth: int = DEFAULT_MAX_JSON_DEPTH) -> bytes:
    """RFC 8785 Canonical JSON (JCS) for HTTP/wire boundaries (UTF-8, sorted keys, no spaces, no floats)."""
    _check_jcs_safe(obj, max_depth=max_depth)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def domain_hash_jcs_sha256(tag: str, obj: Any) -> bytes:
    """Domain-separated SHA-256 commitment over RFC 8785 JCS (valun-bank/1 MCP envelopes)."""
    tag_bytes = tag.encode("utf-8")
    if b"\x00" in tag_bytes:
        raise ValueError("domain tag must not contain NUL byte")
    return sha256(tag_bytes + b"\x00" + jcs_encode(obj))


def check_atomic_u64(value: int, *, allow_zero: bool = True, name: str = "amount") -> int:
    """Enforce ADR-001 integer atomic unit bounds: 0 <= value <= 2^63 - 1 (ErgoScript signed Long safe)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {type(value).__name__}")
    lo = 0 if allow_zero else 1
    if value < lo or value > (1 << 63) - 1:
        raise ValueError(f"{name}={value} outside safe Ergo Long range [{lo}, 2^63-1]")
    return value
