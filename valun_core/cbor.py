"""Deterministic RFC 8949 CBOR, RFC 8785 JCS JSON, BLAKE2b-256 domain commitments, and typed 33-byte refs.

Rules enforced per ADR-001:
- Canonical RFC 8949 encoding (shortest integer forms, deterministic key sorting by encoded CBOR bytes,
  no indefinite-length items, floats strictly forbidden, duplicate map keys strictly rejected on decode).
- Domain-separated BLAKE2b-256: H_tag(x) = BLAKE2b256(UTF8(tag) || 0x00 || CBOR(x)).
- 33-byte typed references (0x01..0x06) preventing Ergo EIP-4 boxId == tokenId aliasing.
"""

from __future__ import annotations

import re
import struct
from enum import IntEnum
from operator import itemgetter

try:
    from _blake2 import blake2b as _blake2b
except ImportError:  # pragma: no cover
    from hashlib import blake2b as _blake2b

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any


class CborError(ValueError):
    """Raised when CBOR input violates deterministic RFC 8949 rules."""


DEFAULT_MAX_JSON_DEPTH = 64
_JSON_DEPTH_TOKEN_RE = re.compile(r'[{}\[\]"\\]')


class JsonDepthError(ValueError):
    """Raised when JSON input or an object graph exceeds the maximum container nesting depth."""

    error_code = "E_JSON_DEPTH"


def check_json_depth(text: str, *, max_depth: int = DEFAULT_MAX_JSON_DEPTH) -> None:
    """Iteratively verify JSON container nesting depth does not exceed `max_depth` in linear O(n) time."""
    if max_depth < 1:
        raise ValueError("max_depth must be at least 1")
    depth = 0
    in_string = False
    pos = 0
    n = len(text)
    while pos < n:
        match = _JSON_DEPTH_TOKEN_RE.search(text, pos)
        if match is None:
            break
        ch = match.group(0)
        pos = match.end()
        if in_string:
            if ch == "\\":
                pos += 1
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "{" or ch == "[":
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


_OBJECT_SETATTR = object.__setattr__


class TypedRef33:
    """Typed 33-byte reference: 1-byte RefKind prefix || 32-byte digest/id."""

    __slots__ = ("kind", "raw_id")
    __match_args__ = ("kind", "raw_id")

    kind: RefKind
    raw_id: bytes

    def __init__(self, kind: RefKind, raw_id: bytes) -> None:
        if not isinstance(kind, RefKind):
            raise ValueError(f"invalid RefKind: {kind!r}")
        if not isinstance(raw_id, (bytes, bytearray)) or len(raw_id) != 32:
            raise ValueError("TypedRef33 raw_id must be exactly 32 bytes")
        _OBJECT_SETATTR(self, "kind", kind)
        _OBJECT_SETATTR(self, "raw_id", bytes(raw_id) if isinstance(raw_id, bytearray) else raw_id)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(f"cannot assign to field {name!r}")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"cannot delete field {name!r}")

    def __eq__(self, other: object) -> bool:
        if type(other) is TypedRef33 or isinstance(other, TypedRef33):
            return self.kind == other.kind and self.raw_id == other.raw_id
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self.kind, self.raw_id))

    def __repr__(self) -> str:
        return f"TypedRef33(kind={self.kind!r}, raw_id={self.raw_id!r})"

    def __reduce__(self) -> tuple[Any, ...]:
        return (self.__class__, (self.kind, self.raw_id))

    def to_bytes(self) -> bytes:
        return bytes([int(self.kind)]) + self.raw_id

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    @classmethod
    def from_bytes(cls, data: bytes, expected_kind: RefKind | None = None) -> TypedRef33:
        if type(data) is not bytes and not isinstance(data, (bytes, bytearray)):
            raise ValueError("TypedRef33 input must be bytes")
        if len(data) != 33:
            raise ValueError(f"TypedRef33 must be 33 bytes, got {len(data)}")
        try:
            kind = RefKind(data[0])
        except ValueError as exc:
            raise ValueError(f"unknown TypedRef33 tag 0x{data[0]:02x}") from exc
        if expected_kind is not None and kind != expected_kind:
            raise ValueError(f"expected RefKind {expected_kind.name}, got {kind.name}")
        return cls(kind=kind, raw_id=data[1:])


# Precomputed immutable CBOR header tables for 0..255 across major types 0..5
_FIRST = itemgetter(0)
_POS_256: tuple[bytes, ...] = tuple(bytes((i,)) for i in range(24)) + tuple(
    bytes((0x18, i)) for i in range(24, 256)
)
_NEG_256: tuple[bytes, ...] = tuple(bytes((0x20 | i,)) for i in range(24)) + tuple(
    bytes((0x38, i)) for i in range(24, 256)
)
_BYTES_256: tuple[bytes, ...] = tuple(bytes((0x40 | i,)) for i in range(24)) + tuple(
    bytes((0x58, i)) for i in range(24, 256)
)
_STR_256: tuple[bytes, ...] = tuple(bytes((0x60 | i,)) for i in range(24)) + tuple(
    bytes((0x78, i)) for i in range(24, 256)
)
_ARR_256: tuple[bytes, ...] = tuple(bytes((0x80 | i,)) for i in range(24)) + tuple(
    bytes((0x98, i)) for i in range(24, 256)
)
_MAP_256: tuple[bytes, ...] = tuple(bytes((0xA0 | i,)) for i in range(24)) + tuple(
    bytes((0xB8, i)) for i in range(24, 256)
)

_PACK_U16 = struct.Struct(">BH").pack
_PACK_U32 = struct.Struct(">BI").pack
_PACK_U64 = struct.Struct(">BQ").pack
_UNPACK_U16 = struct.Struct(">H").unpack_from
_UNPACK_U32 = struct.Struct(">I").unpack_from
_UNPACK_U64 = struct.Struct(">Q").unpack_from

# Append-only bounded caches mapping immutable short str <-> encoded CBOR key bytes
_ENC_STR_KEY_CACHE: dict[str, bytes] = {}
_DEC_STR_KEY_CACHE: dict[bytes, str] = {}


def _encode_uint_large(prefix: int, value: int) -> bytes:
    if value <= 0xFFFF:
        return _PACK_U16(prefix | 25, value)
    if value <= 0xFFFFFFFF:
        return _PACK_U32(prefix | 26, value)
    if value <= 0xFFFFFFFFFFFFFFFF:
        return _PACK_U64(prefix | 27, value)
    raise CborError(f"integer ({value.bit_length()}-bit) exceeds 64-bit CBOR range")


def _encode_uint(major: int, value: int) -> bytes:
    if value < 0:
        raise CborError("negative value in _encode_uint")
    prefix = major << 5
    if value < 24:
        return bytes((prefix | value,))
    if value <= 0xFF:
        return bytes((prefix | 24, value))
    return _encode_uint_large(prefix, value)


def _encode_int_bytes(val: int) -> bytes:
    if val >= 0:
        return _POS_256[val] if val < 256 else _encode_uint_large(0x00, val)
    inv = -1 - val
    return _NEG_256[inv] if inv < 256 else _encode_uint_large(0x20, inv)


def _encode_sub(obj: Any, depth: int) -> bytes:
    out = bytearray()
    _encode_into(obj, out.extend, depth)
    return bytes(out)


def _encode_into(
    obj: Any,
    out_extend: Any,
    depth: int = 0,
    _kget: Any = _ENC_STR_KEY_CACHE.get,
) -> None:
    if depth > 64:
        raise CborError("CBOR nesting depth limit exceeded")
    t = type(obj)
    if t is str:
        try:
            raw = obj.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CborError("invalid UTF-8 string (unpaired surrogate)") from exc
        n = len(raw)
        out_extend(_STR_256[n] if n < 256 else _encode_uint_large(0x60, n))
        out_extend(raw)
    elif t is int:
        if obj >= 0:
            out_extend(_POS_256[obj] if obj < 256 else _encode_uint_large(0x00, obj))
        else:
            inv = -1 - obj
            out_extend(_NEG_256[inv] if inv < 256 else _encode_uint_large(0x20, inv))
    elif t is bytes:
        n = len(obj)
        out_extend(_BYTES_256[n] if n < 256 else _encode_uint_large(0x40, n))
        out_extend(obj)
    elif t is dict:
        n = len(obj)
        if n == 0:
            out_extend(b"\xa0")
            return
        next_depth = depth + 1
        pairs: list[tuple[bytes, Any]] = []
        pairs_append = pairs.append
        need_dup_check = False
        for k, v in obj.items():
            tk = type(k)
            if tk is str:
                ek = _kget(k)
                if ek is None:
                    try:
                        raw = k.encode("utf-8")
                    except UnicodeEncodeError as exc:
                        raise CborError("invalid UTF-8 string (unpaired surrogate)") from exc
                    kl = len(raw)
                    ek = (_STR_256[kl] if kl < 256 else _encode_uint_large(0x60, kl)) + raw
                    if len(_ENC_STR_KEY_CACHE) < 4096 and kl <= 64:
                        _ENC_STR_KEY_CACHE[k] = ek
            elif tk is int:
                ek = _POS_256[k] if 0 <= k < 256 else _encode_int_bytes(k)
            else:
                need_dup_check = True
                ek = _encode_sub(k, next_depth)
            pairs_append((ek, v))
        if n > 1:
            pairs.sort(key=_FIRST)
            if need_dup_check:
                prev_ek: bytes | None = None
                for ek, _ in pairs:
                    if ek == prev_ek:
                        raise CborError("duplicate encoded CBOR map key")
                    prev_ek = ek
        out_extend(_MAP_256[n] if n < 256 else _encode_uint_large(0xA0, n))
        for ek, v in pairs:
            out_extend(ek)
            _encode_into(v, out_extend, next_depth)
    elif t is list or t is tuple:
        n = len(obj)
        out_extend(_ARR_256[n] if n < 256 else _encode_uint_large(0x80, n))
        next_depth = depth + 1
        for item in obj:
            _encode_into(item, out_extend, next_depth)
    elif obj is None:
        out_extend(b"\xf6")
    elif t is bool:
        out_extend(b"\xf5" if obj else b"\xf4")
    elif t is TypedRef33:
        out_extend(b"\x58\x21")
        out_extend(obj.to_bytes())
    elif t is bytearray:
        n = len(obj)
        out_extend(_BYTES_256[n] if n < 256 else _encode_uint_large(0x40, n))
        out_extend(obj)
    elif t is float:
        raise CborError("floating-point values are strictly forbidden in Valun CBOR")
    else:
        if isinstance(obj, bool):
            out_extend(b"\xf5" if obj else b"\xf4")
        elif isinstance(obj, float):
            raise CborError("floating-point values are strictly forbidden in Valun CBOR")
        elif isinstance(obj, int):
            out_extend(_encode_int_bytes(int(obj)))
        elif isinstance(obj, (bytes, bytearray)):
            raw = bytes(obj)
            n = len(raw)
            out_extend(_BYTES_256[n] if n < 256 else _encode_uint_large(0x40, n))
            out_extend(raw)
        elif isinstance(obj, str):
            try:
                raw = str(obj).encode("utf-8")
            except UnicodeEncodeError as exc:
                raise CborError("invalid UTF-8 string (unpaired surrogate)") from exc
            n = len(raw)
            out_extend(_STR_256[n] if n < 256 else _encode_uint_large(0x60, n))
            out_extend(raw)
        elif isinstance(obj, (list, tuple)):
            n = len(obj)
            out_extend(_ARR_256[n] if n < 256 else _encode_uint_large(0x80, n))
            next_depth = depth + 1
            for item in obj:
                _encode_into(item, out_extend, next_depth)
        elif isinstance(obj, dict):
            _encode_into(dict(obj), out_extend, depth)
        elif isinstance(obj, TypedRef33):
            raw = obj.to_bytes()
            n = len(raw)
            out_extend(_BYTES_256[n] if n < 256 else _encode_uint_large(0x40, n))
            out_extend(raw)
        else:
            raise CborError(f"unsupported CBOR type: {type(obj).__name__}")


def cbor_encode(obj: Any) -> bytes:
    """Encode a Python value into deterministic RFC 8949 CBOR (floats forbidden)."""
    t = type(obj)
    if t is int:
        return _POS_256[obj] if 0 <= obj < 256 else _encode_int_bytes(obj)
    if t is bytes:
        n = len(obj)
        return (_BYTES_256[n] if n < 256 else _encode_uint_large(0x40, n)) + obj
    if t is str:
        try:
            raw = obj.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CborError("invalid UTF-8 string (unpaired surrogate)") from exc
        n = len(raw)
        return (_STR_256[n] if n < 256 else _encode_uint_large(0x60, n)) + raw
    if obj is None:
        return b"\xf6"
    if t is bool:
        return b"\xf5" if obj else b"\xf4"
    out = bytearray()
    _encode_into(obj, out.extend)
    return bytes(out)


def _decode_uint_slow(buf: bytes, pos: int, n_buf: int, ai: int) -> tuple[int, int]:
    if ai == 24:
        if pos + 1 > n_buf:
            raise CborError("truncated 1-byte CBOR uint")
        val = buf[pos]
        if val < 24:
            raise CborError("non-canonical 1-byte CBOR uint")
        return val, pos + 1
    if ai == 25:
        if pos + 2 > n_buf:
            raise CborError("truncated 2-byte CBOR uint")
        val = _UNPACK_U16(buf, pos)[0]
        if val <= 0xFF:
            raise CborError("non-canonical 2-byte CBOR uint")
        return val, pos + 2
    if ai == 26:
        if pos + 4 > n_buf:
            raise CborError("truncated 4-byte CBOR uint")
        val = _UNPACK_U32(buf, pos)[0]
        if val <= 0xFFFF:
            raise CborError("non-canonical 4-byte CBOR uint")
        return val, pos + 4
    if ai == 27:
        if pos + 8 > n_buf:
            raise CborError("truncated 8-byte CBOR uint")
        val = _UNPACK_U64(buf, pos)[0]
        if val <= 0xFFFFFFFF:
            raise CborError("non-canonical 8-byte CBOR uint")
        return val, pos + 8
    raise CborError(f"indefinite or invalid CBOR additional info: {ai}")


def _decode_at(
    buf: bytes,
    pos: int,
    n_buf: int,
    depth: int = 0,
    _kget: Any = _DEC_STR_KEY_CACHE.get,
    _u16: Any = _UNPACK_U16,
    _u32: Any = _UNPACK_U32,
    _u64: Any = _UNPACK_U64,
) -> tuple[Any, int]:
    if depth > 64:
        raise CborError("CBOR nesting depth limit exceeded")
    if pos >= n_buf:
        raise CborError("unexpected EOF in CBOR stream")
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:
        if ai < 24:
            return ai, pos
        return _decode_uint_slow(buf, pos, n_buf, ai)
    if major == 1:
        if ai < 24:
            return -1 - ai, pos
        val, pos = _decode_uint_slow(buf, pos, n_buf, ai)
        return -1 - val, pos
    if major == 2:
        if ai < 24:
            length = ai
        elif ai == 24:
            if pos >= n_buf:
                raise CborError("truncated 1-byte CBOR uint")
            length = buf[pos]
            if length < 24:
                raise CborError("non-canonical 1-byte CBOR uint")
            pos += 1
        else:
            length, pos = _decode_uint_slow(buf, pos, n_buf, ai)
        end = pos + length
        if end > n_buf:
            raise CborError("truncated CBOR byte string")
        return buf[pos:end], end
    if major == 3:
        if ai < 24:
            length = ai
        elif ai == 24:
            if pos >= n_buf:
                raise CborError("truncated 1-byte CBOR uint")
            length = buf[pos]
            if length < 24:
                raise CborError("non-canonical 1-byte CBOR uint")
            pos += 1
        else:
            length, pos = _decode_uint_slow(buf, pos, n_buf, ai)
        end = pos + length
        if end > n_buf:
            raise CborError("truncated CBOR text string")
        try:
            return buf[pos:end].decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise CborError("invalid UTF-8 in CBOR text string") from exc
    if major == 4:
        if ai < 24:
            length = ai
        else:
            length, pos = _decode_uint_slow(buf, pos, n_buf, ai)
        next_depth = depth + 1
        if length > 0 and next_depth > 64:
            raise CborError("CBOR nesting depth limit exceeded")
        arr: list[Any] = []
        arr_append = arr.append
        for _ in range(length):
            if pos >= n_buf:
                raise CborError("unexpected EOF in CBOR stream")
            vb = buf[pos]
            if vb < 24:
                arr_append(vb)
                pos += 1
            elif 0x60 <= vb <= 0x77:
                slen = vb & 0x1F
                send = pos + 1 + slen
                if send > n_buf:
                    raise CborError("truncated CBOR text string")
                try:
                    arr_append(buf[pos + 1 : send].decode("utf-8"))
                except UnicodeDecodeError as exc:
                    raise CborError("invalid UTF-8 in CBOR text string") from exc
                pos = send
            else:
                item, pos = _decode_at(buf, pos, n_buf, next_depth)
                arr_append(item)
        return arr, pos
    if major == 5:
        if ai < 24:
            length = ai
        else:
            length, pos = _decode_uint_slow(buf, pos, n_buf, ai)
        next_depth = depth + 1
        if length > 0 and next_depth > 64:
            raise CborError("CBOR nesting depth limit exceeded")
        result: dict[Any, Any] = {}
        prev_key_bytes: bytes | None = None
        for _ in range(length):
            if pos >= n_buf:
                raise CborError("unexpected EOF in CBOR stream")
            kb = buf[pos]
            if 0x60 <= kb <= 0x77:
                klen = kb & 0x1F
                kend = pos + 1 + klen
                if kend > n_buf:
                    raise CborError("truncated CBOR text string")
                key_bytes = buf[pos:kend]
                key: Any = _kget(key_bytes)
                if key is None:
                    try:
                        key = buf[pos + 1 : kend].decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise CborError("invalid UTF-8 in CBOR text string") from exc
                    if len(_DEC_STR_KEY_CACHE) < 4096:
                        _DEC_STR_KEY_CACHE[key_bytes] = key
                pos = kend
            elif kb < 24:
                key_bytes = _POS_256[kb]
                key = kb
                pos += 1
            else:
                key_start = pos
                key, pos = _decode_at(buf, pos, n_buf, next_depth)
                key_bytes = buf[key_start:pos]
                if isinstance(key, (list, dict)):
                    raise CborError("unhashable composite CBOR map key")
            if prev_key_bytes is not None and key_bytes <= prev_key_bytes:
                if key_bytes == prev_key_bytes:
                    raise CborError("duplicate CBOR map key")
                raise CborError("non-canonical CBOR map key ordering")
            prev_key_bytes = key_bytes

            if pos >= n_buf:
                raise CborError("unexpected EOF in CBOR stream")
            vb = buf[pos]
            if vb < 24:
                val: Any = vb
                pos += 1
            elif vb <= 27:
                if vb == 24:
                    if pos + 2 > n_buf:
                        raise CborError("truncated 1-byte CBOR uint")
                    val = buf[pos + 1]
                    if val < 24:
                        raise CborError("non-canonical 1-byte CBOR uint")
                    pos += 2
                elif vb == 25:
                    if pos + 3 > n_buf:
                        raise CborError("truncated 2-byte CBOR uint")
                    val = _u16(buf, pos + 1)[0]
                    if val <= 0xFF:
                        raise CborError("non-canonical 2-byte CBOR uint")
                    pos += 3
                elif vb == 26:
                    if pos + 5 > n_buf:
                        raise CborError("truncated 4-byte CBOR uint")
                    val = _u32(buf, pos + 1)[0]
                    if val <= 0xFFFF:
                        raise CborError("non-canonical 4-byte CBOR uint")
                    pos += 5
                else:
                    if pos + 9 > n_buf:
                        raise CborError("truncated 8-byte CBOR uint")
                    val = _u64(buf, pos + 1)[0]
                    if val <= 0xFFFFFFFF:
                        raise CborError("non-canonical 8-byte CBOR uint")
                    pos += 9
            elif 0x60 <= vb <= 0x77:
                slen = vb & 0x1F
                send = pos + 1 + slen
                if send > n_buf:
                    raise CborError("truncated CBOR text string")
                try:
                    val = buf[pos + 1 : send].decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise CborError("invalid UTF-8 in CBOR text string") from exc
                pos = send
            elif vb == 0x58:
                if pos + 2 > n_buf:
                    raise CborError("truncated 1-byte CBOR uint")
                blen = buf[pos + 1]
                if blen < 24:
                    raise CborError("non-canonical 1-byte CBOR uint")
                bend = pos + 2 + blen
                if bend > n_buf:
                    raise CborError("truncated CBOR byte string")
                val = buf[pos + 2 : bend]
                pos = bend
            elif 0x40 <= vb <= 0x57:
                blen = vb & 0x1F
                bend = pos + 1 + blen
                if bend > n_buf:
                    raise CborError("truncated CBOR byte string")
                val = buf[pos + 1 : bend]
                pos = bend
            elif 0xF4 <= vb <= 0xF6:
                val = False if vb == 0xF4 else (True if vb == 0xF5 else None)
                pos += 1
            else:
                val, pos = _decode_at(buf, pos, n_buf, next_depth)
            result[key] = val
        if len(result) != length:
            raise CborError("duplicate or colliding CBOR map key")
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
    if type(data) is bytes:
        buf = data
    elif isinstance(data, (bytes, bytearray)):
        buf = bytes(data)
    else:
        raise CborError("input must be bytes")
    n_buf = len(buf)
    val, end = _decode_at(buf, 0, n_buf, 0)
    if end != n_buf:
        raise CborError(f"trailing {n_buf - end} bytes after CBOR value")
    return val


def blake2b256(data: bytes) -> bytes:
    """Compute standard 32-byte BLAKE2b-256 digest (matches ErgoScript blake2b256)."""
    return _blake2b(data, digest_size=32).digest()


_sha256_ctor: Any = None


def sha256(data: bytes) -> bytes:
    """Compute standard 32-byte SHA-256 digest (Lightning BOLT11/HTLC & MCP envelopes)."""
    global _sha256_ctor
    ctor = _sha256_ctor
    if ctor is None:
        import hashlib

        ctor = hashlib.sha256
        _sha256_ctor = ctor
    return ctor(data).digest()


def domain_hash_cbor(tag: str, obj: Any) -> bytes:
    """Domain-separated BLAKE2b-256 commitment: BLAKE2b256(UTF8(tag) || 0x00 || CBOR(obj))."""
    tag_bytes = tag.encode("utf-8")
    if b"\x00" in tag_bytes:
        raise ValueError("domain tag must not contain NUL byte")
    out = bytearray(tag_bytes)
    out.append(0)
    _encode_into(obj, out.extend)
    return _blake2b(out, digest_size=32).digest()


_POS_INF = float("inf")
_NEG_INF = float("-inf")
_jcs_encode_str: Any = None

def _check_jcs_safe(obj: Any, *, max_depth: int = DEFAULT_MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in cur):
                raise CborError("lone UTF-16 surrogate forbidden in Valun JCS")
            continue
        if isinstance(cur, float):
            if cur != cur or cur == _POS_INF or cur == _NEG_INF:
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
    global _jcs_encode_str
    _check_jcs_safe(obj, max_depth=max_depth)
    enc = _jcs_encode_str
    if enc is None:
        import json

        enc = json.JSONEncoder(
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode
        _jcs_encode_str = enc
    return enc(obj).encode("utf-8")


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
        v_desc = (
            str(value)
            if -((1 << 128) - 1) <= value <= ((1 << 128) - 1)
            else f"<{value.bit_length()}-bit int>"
        )
        raise ValueError(f"{name}={v_desc} outside safe Ergo Long range [{lo}, 2^63-1]")
    return value
