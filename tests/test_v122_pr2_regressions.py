"""Regression tests for PR #2 follow-up fixes (frost_threshold, surety_kernel, CI workflow)."""

from __future__ import annotations

import hmac
from pathlib import Path

import pytest

from valun_core import frost_threshold as ft
from valun_core import surety_kernel as sk
from valun_core.schnorr import KeyPair


def test_frost_threshold_schnorr_verify_uses_hmac_compare_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    kp = KeyPair.from_seed(b"v122-frost-ct-key")
    msg = b"v122-frost-constant-time-verify-msg"
    sig = ft.schnorr_sign(msg, kp.secret_bytes, kp.pubkey)

    calls: list[tuple[bytes, bytes]] = []
    real_compare = hmac.compare_digest

    def _spy_compare(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(ft.hmac, "compare_digest", _spy_compare)
    assert ft.schnorr_verify(sig, msg, kp.pubkey) is True
    assert len(calls) == 1
    assert isinstance(calls[0][0], bytes) and len(calls[0][0]) == 33
    assert isinstance(calls[0][1], bytes) and len(calls[0][1]) == 33

    # Tampered z (preserving positive e and z) must still invoke compare_digest and return False.
    bad_sig = sig[:-1] + bytes([sig[-1] ^ 1])
    assert ft.schnorr_verify(bad_sig, msg, kp.pubkey) is False
    assert len(calls) == 2

    # None point short-circuits safely to False without encoding None.
    monkeypatch.setattr(ft, "_mul", lambda _k, _pt=ft.G: None)
    assert ft.schnorr_verify(sig, msg, kp.pubkey) is False
    assert len(calls) == 2


def test_surety_kernel_resolve_ergo_jar_checks_home_before_windows_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ERGO_JAR", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    expected_home_jar = tmp_path / "ergo-mainnet" / "ergo-6.0.8.jar"

    # When present in Path.home()/ergo-mainnet, it is chosen before any fallback.
    expected_home_jar.parent.mkdir(parents=True, exist_ok=True)
    expected_home_jar.write_bytes(b"fake-jar")
    assert sk.resolve_ergo_jar() == expected_home_jar

    # When no candidate exists, fallback resolves to Path.home()/ergo-mainnet/ergo-6.0.8.jar
    # (unless one of the legacy paths happens to exist on this machine).
    expected_home_jar.unlink()
    orig_exists = Path.exists
    monkeypatch.setattr(Path, "exists", lambda self: False)
    try:
        assert sk.resolve_ergo_jar() == expected_home_jar
    finally:
        monkeypatch.setattr(Path, "exists", orig_exists)


def test_ci_workflow_installs_setuptools_and_wheel_before_pytest() -> None:
    ci_path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
    text = ci_path.read_text(encoding="utf-8")
    pip_idx = text.index("pip install --upgrade pip setuptools wheel")
    pytest_idx = text.index("pytest -q")
    assert pip_idx < pytest_idx
