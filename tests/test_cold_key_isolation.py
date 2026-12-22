"""RC3 cold-key isolation tests: ownerColdSk must NEVER be derived from hot VALUN_NODE_SEED."""

from __future__ import annotations

import json
import pathlib
from unittest.mock import patch

import pytest

from valun_core.schnorr import KeyPair
from valun_core.valun_cli import main as cli_main


def test_node_start_fails_closed_without_owner_pubkey(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VALUN_OWNER_COLD_PUBKEY_HEX", raising=False)
    monkeypatch.delenv("VALUN_ALLOW_DEV_SHARED_COLD_SEED", raising=False)
    monkeypatch.delenv("VALUN_ENCLAVE_MODE", raising=False)
    db_file = tmp_path / "no_owner.db"
    with pytest.raises(SystemExit) as exc:
        cli_main(["node", "start", "--name", "test-fail", "--db", str(db_file), "--duration-sec", "0.01"])
    assert "E_COLD_KEY_SEPARATION" in str(exc.value)


def test_node_start_rejects_owner_equal_to_bank_hot_key(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VALUN_OWNER_COLD_PUBKEY_HEX", raising=False)
    seed_hex = "11" * 32
    bank_kp = KeyPair.from_seed(bytes.fromhex(seed_hex), domain="valun/bank/1")
    db_file = tmp_path / "same_key.db"
    with pytest.raises(SystemExit) as exc:
        cli_main([
            "node", "start",
            "--name", "same-key",
            "--seed", seed_hex,
            "--owner-pubkey", bank_kp.pubkey.hex(),
            "--db", str(db_file),
            "--duration-sec", "0.01",
        ])
    assert "E_COLD_KEY_SEPARATION" in str(exc.value)


def test_node_start_rejects_off_curve_owner_pubkey(tmp_path: pathlib.Path) -> None:
    # x = 5 -> 5^3 + 7 = 132 is a quadratic non-residue mod secp256k1 P
    off_curve_hex = "02" + (5).to_bytes(32, "big").hex()
    db_file = tmp_path / "off_curve.db"
    with pytest.raises(SystemExit) as exc:
        cli_main([
            "node", "start",
            "--name", "off-curve",
            "--owner-pubkey", off_curve_hex,
            "--db", str(db_file),
            "--duration-sec", "0.01",
        ])
    assert "E_COLD_KEY_SEPARATION" in str(exc.value)


def test_enclave_mode_forbids_dev_shared_cold_seed(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VALUN_OWNER_COLD_PUBKEY_HEX", raising=False)
    monkeypatch.setenv("VALUN_ENCLAVE_MODE", "1")
    db_file = tmp_path / "enclave_shared.db"
    with pytest.raises(SystemExit) as exc:
        cli_main([
            "node", "start",
            "--name", "enclave-deny",
            "--dev-unsafe-shared-cold-seed",
            "--db", str(db_file),
            "--duration-sec", "0.01",
        ])
    assert "E_COLD_KEY_SEPARATION" in str(exc.value)


def test_node_start_with_owner_pubkey_never_derives_owner_secret_key(
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VALUN_ALLOW_DEV_SHARED_COLD_SEED", raising=False)
    cold_owner = KeyPair.from_seed(b"airgapped-cold-hsm-owner-rc3")
    seed_hex = "22" * 32
    db_file = tmp_path / "isolated_cold.db"

    orig_from_seed = KeyPair.from_seed
    seen_domains: list[str] = []

    def spy_from_seed(seed: bytes, *, domain: str = "valun/key/1") -> KeyPair:
        seen_domains.append(domain)
        assert domain != "valun/owner/1", "hot node MUST NEVER derive ownerColdSk from VALUN_NODE_SEED!"
        return orig_from_seed(seed, domain=domain)

    with patch.object(KeyPair, "from_seed", side_effect=spy_from_seed):
        rc = cli_main([
            "node", "start",
            "--name", "isolated-bank",
            "--seed", seed_hex,
            "--owner-pubkey", cold_owner.pubkey.hex(),
            "--acceptance-house",
            "--db", str(db_file),
            "--duration-sec", "0.05",
        ])
    assert rc == 0
    assert "valun/bank/1" in seen_domains
    assert "valun/owner/1" not in seen_domains
    payload = json.loads(capsys.readouterr().out)
    assert payload["cold_key_isolated"] is True
    assert payload["owner_pubkey"] == cold_owner.pubkey.hex()
    assert payload["owner_pubkey"] != payload["bank_pubkey"]
