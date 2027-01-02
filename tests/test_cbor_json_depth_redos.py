"""Regression tests for RT03-01: linear O(n) zero-backtracking check_json_depth() in valun_core/cbor.py."""

from __future__ import annotations

import time

import pytest

from valun_core.cbor import DEFAULT_MAX_JSON_DEPTH, JsonDepthError, check_json_depth


@pytest.mark.parametrize(
    "payload",
    [
        '"' + ("a" * 62) + "\\",            # exact 64-byte classic catastrophic backtracking trigger
        '"' + ("a\\" * 31) + "\\",          # 64-byte alternating chars + trailing backslash
        '"' + ("\\" * 63),                  # 64-byte unclosed string of backslashes
        '"' + ("a" * 4094) + "\\",          # 4 KiB unclosed string with trailing backslash
        '{"k":"' + ("a" * 57) + "\\",       # exact 64-byte inside object value
    ],
)
def test_rt03_01_check_json_depth_unclosed_string_backslash_linear_no_redos(payload: str) -> None:
    """64-byte (and larger) unclosed-string-with-trailing-backslashes payloads finish in < 50 ms."""
    t0 = time.perf_counter()
    check_json_depth(payload, max_depth=DEFAULT_MAX_JSON_DEPTH)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"check_json_depth took {elapsed_ms:.2f} ms (possible ReDoS regression)"


def test_rt03_01_check_json_depth_preserves_depth_bounds_and_escape_semantics() -> None:
    """Preserve exact JsonDepthError, ValueError, and string/escape handling semantics."""
    with pytest.raises(ValueError, match="max_depth"):
        check_json_depth("{}", max_depth=0)

    # Exact max_depth passes
    check_json_depth("[" * 64 + "]" * 64, max_depth=64)
    check_json_depth('{"a":' * 4 + "1" + "}" * 4, max_depth=4)

    # Exceeding max_depth raises JsonDepthError with E_JSON_DEPTH
    with pytest.raises(JsonDepthError) as exc_arr:
        check_json_depth("[" * 65 + "]" * 65, max_depth=64)
    assert exc_arr.value.error_code == "E_JSON_DEPTH"

    with pytest.raises(JsonDepthError) as exc_obj:
        check_json_depth('{"a":' * 5 + "1" + "}" * 5, max_depth=4)
    assert exc_obj.value.error_code == "E_JSON_DEPTH"

    # Braces/brackets inside strings (including escaped quotes) must NOT count toward depth
    check_json_depth('{"s":"' + ("{" * 100) + '\\"' + ("[" * 100) + '"}', max_depth=1)

    # Escaped backslash immediately before closing quote DOES close the string
    with pytest.raises(JsonDepthError):
        check_json_depth('{"s":"escaped_backslash\\\\","nested":{"too_deep":1}}', max_depth=1)
