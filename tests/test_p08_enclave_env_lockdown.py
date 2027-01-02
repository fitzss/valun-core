"""P0-8 Part 1: Enclave tee-env-* lockdown & fail-closed startup validation tests."""

from __future__ import annotations

import ast
from pathlib import Path
import shlex
import shutil
import sys
from unittest.mock import Mock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from enclave import enclave_entrypoint as entry
from enclave import kms_seal as seal
from enclave import verify_reproducible as vr
from valun_core.ergo_mainnet import CANONICAL_MAINNET_DARK_BANK_NFT_ID
from valun_core.treasury import OWNER_TREASURY_PUBKEY_HEX

KEY = "projects/valun-prod/locations/us-central1/keyRings/valun-enclave/cryptoKeys/valun-seed"
WIF = "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/valun-enclave/providers/valun-attestation"
URL = "https://enclave.valun.tech"
BUCKET = "valun-prod-sealed"
SEED = bytes(range(32))
DEK = seal.derive_state_dek(SEED)

EXPECTED_SAFE_OPERATIONAL_VARS = (
    "VALUN_NODE_NAME",
    "VALUN_PUBLIC_URL",
    "VALUN_TLS_DOMAIN",
    "VALUN_KMS_KEY_RESOURCE",
    "VALUN_WIF_AUDIENCE",
    "VALUN_SEALED_STATE_GCS_BUCKET",
    "VALUN_KEEPER_INTERVAL_SEC",
    "VALUN_KEEPER_CUSHION_NANOERG",
)

# All 12 security-critical vars stripped from Dockerfile.enclave in P0-8 Part 1.
STRIPPED_SECURITY_CRITICAL_VARS = (
    "VALUN_L1_ANCHOR_MODE",
    "VALUN_L1_VAULT_NFT_ID",
    "VALUN_L1_MIN_CONFIRMATIONS",
    "VALUN_PUBLIC_PREVIEW_ONLY",
    "VALUN_ATTESTATION_AUDIENCE",
    "VALUN_OWNER_COLD_PUBKEY_HEX",
    "VALUN_TLS_MODE",
    "VALUN_SEALED_STATE_OBJECT",
    "VALUN_ERGO_NODE_URL",
    "VALUN_ERGO_MAINNET_PRIMARY",
    "VALUN_ERGO_MAINNET_SECONDARY",
    "VALUN_ERGO_MAINNET_EXPLORER",
)


def _parse_final_stage_dockerfile(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    labels: dict[str, str] = {}
    env: dict[str, str] = {}
    for line in vr.logical_lines(path):
        instruction, *fields = shlex.split(line)
        op = instruction.upper()
        if op == "FROM":
            labels, env = {}, {}
        elif op in {"LABEL", "ENV"}:
            target = labels if op == "LABEL" else env
            for field in fields:
                key, sep, val = field.partition("=")
                assert sep, f"Expected key=value in {op}: {field}"
                target[key] = val
    return labels, env


def _clean_prod_env(**extra: str) -> dict[str, str]:
    base = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "TZ": "UTC",
        "LC_ALL": "C.UTF-8",
        "PYTHONPATH": "/app",
        "VALUN_NODE_NAME": "valun-enclave",
        "VALUN_PUBLIC_URL": URL,
        "VALUN_TLS_DOMAIN": "enclave.valun.tech",
        "VALUN_KMS_KEY_RESOURCE": KEY,
        "VALUN_WIF_AUDIENCE": WIF,
        "VALUN_SEALED_STATE_GCS_BUCKET": BUCKET,
    }
    base.update(extra)
    return base


# ---------------------------------------------------------------------------
# 1. Dockerfile.enclave & verify_reproducible.py static launch-policy lockdown
# ---------------------------------------------------------------------------


def test_dockerfile_allow_env_override_only_strictly_safe_operational_vars():
    dockerfile = REPO_ROOT / "enclave" / "Dockerfile.enclave"
    labels, env = _parse_final_stage_dockerfile(dockerfile)

    assert labels["tee.launch_policy.allow_cmd_override"] == "false"
    assert labels["tee.launch_policy.log_redirect"] == "never"
    assert labels["tee.launch_policy.allow_cgroups"] == "false"

    raw_overrides = labels["tee.launch_policy.allow_env_override"]
    overrides = raw_overrides.split(",")
    assert tuple(overrides) == EXPECTED_SAFE_OPERATIONAL_VARS
    assert len(overrides) == len(set(overrides))
    assert all(v == v.strip() and "*" not in v and "?" not in v for v in overrides)

    # None of the 12 stripped security-critical vars may remain in allow_env_override or ENV.
    override_set = set(overrides)
    for var in STRIPPED_SECURITY_CRITICAL_VARS:
        assert var not in override_set, f"{var} must not be host-overridable in Dockerfile.enclave"
        assert var not in env, f"{var} must not be baked into Dockerfile.enclave ENV"

    # None of the explicitly forbidden key/attestation/measurement/downgrade/runtime vars may appear.
    for var in entry.FORBIDDEN_PRODUCTION_ENV_VARS:
        assert var not in override_set, f"Forbidden var {var} found in allow_env_override"

    # Hardening posture intact
    text = dockerfile.read_text(encoding="utf-8")
    assert "USER 65532:65532" in text
    assert "EXPOSE 8443" in text
    assert 'ENTRYPOINT ["/usr/local/bin/python", "-I", "/app/enclave/enclave_entrypoint.py"]' in text


def test_three_way_policy_sync_and_disjoint_sets():
    dockerfile = REPO_ROOT / "enclave" / "Dockerfile.enclave"
    labels, _ = _parse_final_stage_dockerfile(dockerfile)
    dockerfile_vars = tuple(labels["tee.launch_policy.allow_env_override"].split(","))

    assert dockerfile_vars == vr.ALLOWED_ENV_OVERRIDES
    assert set(dockerfile_vars) == entry.ALLOWED_PRODUCTION_ENV_OVERRIDES
    assert vr.POLICY["allow_env_override"] == ",".join(EXPECTED_SAFE_OPERATIONAL_VARS)

    # Allowed and forbidden sets must be strictly disjoint (case-insensitively).
    allowed_upper = {k.upper() for k in entry.ALLOWED_PRODUCTION_ENV_OVERRIDES}
    entry_forbidden_upper = {k.upper() for k in entry.FORBIDDEN_PRODUCTION_ENV_VARS}
    vr_forbidden_upper = {k.upper() for k in vr.FORBIDDEN}
    assert allowed_upper.isdisjoint(entry_forbidden_upper)
    assert allowed_upper.isdisjoint(vr_forbidden_upper)

    # Every stripped security-critical var is explicitly in both denylists.
    for var in STRIPPED_SECURITY_CRITICAL_VARS:
        assert var in entry.FORBIDDEN_PRODUCTION_ENV_VARS
        assert var in vr.FORBIDDEN

    audit = vr.audit_reproducibility_static(REPO_ROOT)
    assert tuple(audit["allow_env_override"]) == EXPECTED_SAFE_OPERATIONAL_VARS


@pytest.mark.parametrize(
    "injected_var",
    [
        *STRIPPED_SECURITY_CRITICAL_VARS,
        "VALUN_NODE_SEED",
        "VALUN_OPERATOR_TOKEN",
        "VALUN_ALLOW_LEGACY_VALUNENC1",
        "VALUN_ALLOW_SYNTHETIC_NIPOPOW",
        "VALUN_EXPECTED_ENCLAVE_DIGEST",
        "VALUN_TDX_PINNED_DIGEST",
        "VALUN_OWNER_TREASURY_ADDRESS",
        "PYTHONPATH",
        "LD_PRELOAD",
        "HTTPS_PROXY",
        "SSL_CERT_FILE",
        "*",
        "VALUN_*",
    ],
)
def test_verify_reproducible_rejects_reintroduced_forbidden_override(tmp_path: Path, injected_var: str):
    enclave_dir = tmp_path / "enclave"
    enclave_dir.mkdir()
    shutil.copyfile(REPO_ROOT / "enclave" / "requirements-enclave.lock", enclave_dir / "requirements-enclave.lock")
    src = (REPO_ROOT / "enclave" / "Dockerfile.enclave").read_text(encoding="utf-8")
    old_label = f'LABEL "tee.launch_policy.allow_env_override"="{",".join(EXPECTED_SAFE_OPERATIONAL_VARS)}"'
    assert old_label in src
    tampered = src.replace(
        old_label,
        f'LABEL "tee.launch_policy.allow_env_override"="{",".join(EXPECTED_SAFE_OPERATIONAL_VARS)},{injected_var}"',
    )
    (enclave_dir / "Dockerfile.enclave").write_text(tampered, encoding="utf-8")
    with pytest.raises(ValueError, match="Forbidden|Malformed|incorrect"):
        vr.audit_reproducibility_static(tmp_path)


def test_verify_reproducible_rejects_duplicate_or_baked_forbidden_env(tmp_path: Path):
    enclave_dir = tmp_path / "enclave"
    enclave_dir.mkdir()
    shutil.copyfile(REPO_ROOT / "enclave" / "requirements-enclave.lock", enclave_dir / "requirements-enclave.lock")
    src = (REPO_ROOT / "enclave" / "Dockerfile.enclave").read_text(encoding="utf-8")

    # Duplicate entry in allow_env_override
    old_label = f'LABEL "tee.launch_policy.allow_env_override"="{",".join(EXPECTED_SAFE_OPERATIONAL_VARS)}"'
    dup = src.replace(
        old_label,
        f'LABEL "tee.launch_policy.allow_env_override"="{",".join(EXPECTED_SAFE_OPERATIONAL_VARS)},VALUN_NODE_NAME"',
    )
    (enclave_dir / "Dockerfile.enclave").write_text(dup, encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate"):
        vr.audit_reproducibility_static(tmp_path)

    # Sneaking VALUN_L1_ANCHOR_MODE=off via Dockerfile ENV
    baked = src.replace(
        "ENV SOURCE_DATE_EPOCH=0 ",
        "ENV SOURCE_DATE_EPOCH=0 VALUN_L1_ANCHOR_MODE=off ",
    )
    (enclave_dir / "Dockerfile.enclave").write_text(baked, encoding="utf-8")
    with pytest.raises(ValueError, match="Forbidden baked ENV"):
        vr.audit_reproducibility_static(tmp_path)


# ---------------------------------------------------------------------------
# 2. Fail-closed production validation in enclave_entrypoint.py
# ---------------------------------------------------------------------------


def test_validate_production_env_accepts_clean_operational_config():
    env = _clean_prod_env(
        VALUN_KEEPER_INTERVAL_SEC="120",
        VALUN_KEEPER_CUSHION_NANOERG="2000000",
    )
    validated = entry.validate_production_env(env, in_tee=True)
    assert validated == {
        "VALUN_KMS_KEY_RESOURCE": KEY,
        "VALUN_WIF_AUDIENCE": WIF,
        "VALUN_NODE_NAME": "valun-enclave",
        "VALUN_PUBLIC_URL": URL,
        "VALUN_TLS_DOMAIN": "enclave.valun.tech",
        "VALUN_SEALED_STATE_GCS_BUCKET": BUCKET,
        "VALUN_KEEPER_INTERVAL_SEC": "120",
        "VALUN_KEEPER_CUSHION_NANOERG": "2000000",
    }

    # Explicit port on VALUN_PUBLIC_URL with matching VALUN_TLS_DOMAIN passes
    env_port = _clean_prod_env(VALUN_PUBLIC_URL="https://enclave.valun.tech:8443")
    validated_port = entry.validate_production_env(env_port, in_tee=True)
    assert validated_port["VALUN_PUBLIC_URL"] == "https://enclave.valun.tech:8443"
    assert validated_port["VALUN_TLS_DOMAIN"] == "enclave.valun.tech"

    # Absent VALUN_TLS_DOMAIN defaults cleanly to VALUN_PUBLIC_URL hostname
    env_no_tls_domain = _clean_prod_env()
    env_no_tls_domain.pop("VALUN_TLS_DOMAIN")
    validated_default = entry.validate_production_env(env_no_tls_domain, in_tee=True)
    assert validated_default["VALUN_TLS_DOMAIN"] == "enclave.valun.tech"


@pytest.mark.parametrize("forbidden_var", sorted(entry.FORBIDDEN_PRODUCTION_ENV_VARS))
@pytest.mark.parametrize("value", ["1", "off", ""])
def test_validate_production_env_rejects_every_forbidden_var_even_when_empty(forbidden_var: str, value: str):
    env = _clean_prod_env(**{forbidden_var: value})
    with pytest.raises(entry.ForbiddenEnvOverrideError, match="Forbidden production environment override"):
        entry.validate_production_env(env, in_tee=True)


@pytest.mark.parametrize(
    "sneaky_key,sneaky_val",
    [
        ("valun_l1_anchor_mode", "off"),
        ("Valun_Public_Preview_Only", "1"),
        ("valun_owner_cold_pubkey_hex", "02" + "11" * 32),
        ("valun_attestation_audience", "https://evil.example"),
        ("valun_allow_legacy_valunenc1", "true"),
        ("https_proxy", "http://127.0.0.1:8080"),
        ("http_proxy", "http://127.0.0.1:8080"),
        ("all_proxy", "socks5://127.0.0.1:1080"),
        ("ld_preload", "/tmp/evil.so"),
        ("ssl_cert_file", "/tmp/rogue-ca.pem"),
        ("owner_treasury_address", "9fakeAddress"),
        # Raw metadata key leakage
        ("tee-env-VALUN_L1_ANCHOR_MODE", "off"),
        ("TEE_ENV_VALUN_PUBLIC_PREVIEW_ONLY", "1"),
        ("tee-env-VALUN_NODE_NAME", "valun-enclave"),
        # Default-deny on unapproved VALUN_* and wrong-case allowed vars
        ("VALUN_UNKNOWN_BACKDOOR", "1"),
        ("VALUN_FUTURE_OVERRIDE", "enabled"),
        ("VALUN_SCALA_DIR", "/tmp/scala"),
        ("VALUN_REPO_ROOT", "/tmp/repo"),
        ("VALUN_BITCOIND_BIN", "/tmp/bitcoind"),
        ("valun_node_name", "spoofed"),
        ("valun_public_url", "https://evil.example"),
    ],
)
def test_validate_production_env_rejects_case_variants_metadata_and_unknown_valun_vars(
    sneaky_key: str, sneaky_val: str
):
    env = _clean_prod_env(**{sneaky_key: sneaky_val})
    with pytest.raises(entry.ForbiddenEnvOverrideError):
        entry.validate_production_env(env, in_tee=True)


def test_validate_production_env_rejects_pythonpath_tampering_inside_tee():
    env = _clean_prod_env(PYTHONPATH="/tmp/attacker")
    with pytest.raises(entry.ForbiddenEnvOverrideError, match="PYTHONPATH"):
        entry.validate_production_env(env, in_tee=True)

    # Exact measured /app succeeds inside TEE
    assert entry.validate_production_env(_clean_prod_env(PYTHONPATH="/app"), in_tee=True)["VALUN_NODE_NAME"] == "valun-enclave"


@pytest.mark.parametrize(
    "field,bad_value",
    [
        # VALUN_NODE_NAME: flag injection, empty, whitespace, commas, control chars, oversized
        ("VALUN_NODE_NAME", ""),
        ("VALUN_NODE_NAME", "--dev-unsafe-shared-cold-seed"),
        ("VALUN_NODE_NAME", "-h"),
        ("VALUN_NODE_NAME", "node name"),
        ("VALUN_NODE_NAME", "node,tee-env-VALUN_L1_ANCHOR_MODE=off"),
        ("VALUN_NODE_NAME", "node\nfoo"),
        ("VALUN_NODE_NAME", "a" * 65),
        # VALUN_PUBLIC_URL: non-HTTPS, IP/SSRF, localhost, internal, userinfo, path/query/frag, bad port, homoglyph
        ("VALUN_PUBLIC_URL", ""),
        ("VALUN_PUBLIC_URL", "http://enclave.valun.tech"),
        ("VALUN_PUBLIC_URL", "https://127.0.0.1"),
        ("VALUN_PUBLIC_URL", "https://169.254.169.254"),
        ("VALUN_PUBLIC_URL", "https://[::1]"),
        ("VALUN_PUBLIC_URL", "https://localhost"),
        ("VALUN_PUBLIC_URL", "https://metadata.google.internal"),
        ("VALUN_PUBLIC_URL", "https://printer.local"),
        ("VALUN_PUBLIC_URL", "https://user:pass@enclave.valun.tech"),
        ("VALUN_PUBLIC_URL", "https://enclave.valun.tech/"),
        ("VALUN_PUBLIC_URL", "https://enclave.valun.tech/api"),
        ("VALUN_PUBLIC_URL", "https://enclave.valun.tech?x=1"),
        ("VALUN_PUBLIC_URL", "https://enclave.valun.tech#frag"),
        ("VALUN_PUBLIC_URL", "https://enclave.valun.tech:"),
        ("VALUN_PUBLIC_URL", "https://enclave.valun.tech:0"),
        ("VALUN_PUBLIC_URL", "https://enclave.valun.tech:99999"),
        ("VALUN_PUBLIC_URL", "https://encl\u0430ve.valun.tech"),
        ("VALUN_PUBLIC_URL", " https://enclave.valun.tech"),
        # VALUN_TLS_DOMAIN: mismatch vs VALUN_PUBLIC_URL, invalid FQDN, IP, traversal
        ("VALUN_TLS_DOMAIN", ""),
        ("VALUN_TLS_DOMAIN", "evil.example.com"),
        ("VALUN_TLS_DOMAIN", "127.0.0.1"),
        ("VALUN_TLS_DOMAIN", "-bad.valun.tech"),
        ("VALUN_TLS_DOMAIN", "enclave..valun.tech"),
        ("VALUN_TLS_DOMAIN", "enclave.valun.tech,foo"),
        # VALUN_KMS_KEY_RESOURCE & VALUN_WIF_AUDIENCE
        ("VALUN_KMS_KEY_RESOURCE", "projects/../locations/us-central1/keyRings/r/cryptoKeys/k"),
        ("VALUN_KMS_KEY_RESOURCE", "projects/p/locations/us-central1/keyRings/r/cryptoKeys/k?alt=media"),
        ("VALUN_KMS_KEY_RESOURCE", "projects/p/locations/us-central1/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"),
        ("VALUN_WIF_AUDIENCE", "https://evil.example/projects/123/locations/global/workloadIdentityPools/p/providers/q"),
        ("VALUN_WIF_AUDIENCE", "//iam.googleapis.com/projects/\u0661\u0662\u0663/locations/global/workloadIdentityPools/p/providers/q"),
        # VALUN_SEALED_STATE_GCS_BUCKET
        ("VALUN_SEALED_STATE_GCS_BUCKET", ""),
        ("VALUN_SEALED_STATE_GCS_BUCKET", "ab"),
        ("VALUN_SEALED_STATE_GCS_BUCKET", "BAD_UPPERCASE"),
        ("VALUN_SEALED_STATE_GCS_BUCKET", "bucket..name"),
        ("VALUN_SEALED_STATE_GCS_BUCKET", "bucket/object"),
        # VALUN_KEEPER_INTERVAL_SEC
        ("VALUN_KEEPER_INTERVAL_SEC", ""),
        ("VALUN_KEEPER_INTERVAL_SEC", "0"),
        ("VALUN_KEEPER_INTERVAL_SEC", "-60"),
        ("VALUN_KEEPER_INTERVAL_SEC", "29.9"),
        ("VALUN_KEEPER_INTERVAL_SEC", "86401"),
        ("VALUN_KEEPER_INTERVAL_SEC", "nan"),
        ("VALUN_KEEPER_INTERVAL_SEC", "inf"),
        ("VALUN_KEEPER_INTERVAL_SEC", "1e2"),
        ("VALUN_KEEPER_INTERVAL_SEC", " 120"),
        # VALUN_KEEPER_CUSHION_NANOERG
        ("VALUN_KEEPER_CUSHION_NANOERG", ""),
        ("VALUN_KEEPER_CUSHION_NANOERG", "0"),
        ("VALUN_KEEPER_CUSHION_NANOERG", "999999"),
        ("VALUN_KEEPER_CUSHION_NANOERG", "100000000001"),
        ("VALUN_KEEPER_CUSHION_NANOERG", "-1000000"),
        ("VALUN_KEEPER_CUSHION_NANOERG", "2000000.5"),
        ("VALUN_KEEPER_CUSHION_NANOERG", "+2000000"),
        ("VALUN_KEEPER_CUSHION_NANOERG", "\u0662000000"),
    ],
)
def test_validate_production_env_rejects_malformed_operational_vars(field: str, bad_value: str):
    env = _clean_prod_env(**{field: bad_value})
    with pytest.raises(entry.ForbiddenEnvOverrideError):
        entry.validate_production_env(env, in_tee=True)


def test_production_mode_triggers_on_tee_socket_and_requires_both_kms_and_wif(monkeypatch, tmp_path: Path):
    fake_sock = tmp_path / "teeserver.sock"
    fake_sock.write_text("", encoding="utf-8")
    monkeypatch.setattr(seal, "TEE_SOCKET", str(fake_sock))
    monkeypatch.setattr(entry, "os", entry.os)

    # Even with KMS/WIF omitted, TEE socket forces production mode and fails closed.
    env = {
        "PATH": "/usr/bin",
        "VALUN_NODE_NAME": "valun-enclave",
        "VALUN_PUBLIC_URL": URL,
    }
    assert entry.is_production_mode(env) is True
    with pytest.raises(ValueError, match="Both KMS and WIF"):
        entry.validate_production_env(env, in_tee=True)

    # Only KMS without WIF fails closed
    env_kms_only = dict(env, VALUN_KMS_KEY_RESOURCE=KEY)
    assert entry.is_production_mode(env_kms_only) is True
    with pytest.raises(ValueError, match="Both KMS and WIF"):
        entry.validate_production_env(env_kms_only, in_tee=False)

    # Spoofed VALUN_ENCLAVE_MODE=1 without KMS/WIF forces production mode and fails closed
    env_spoof = dict(env, VALUN_ENCLAVE_MODE="1")
    assert entry.is_production_mode(env_spoof) is True
    with pytest.raises(entry.ForbiddenEnvOverrideError, match="VALUN_ENCLAVE_MODE"):
        entry.validate_production_env(env_spoof, in_tee=False)


# ---------------------------------------------------------------------------
# 3. End-to-end main(), State(), and supervise() enforcement & isolation
# ---------------------------------------------------------------------------


def test_main_production_rejects_forbidden_overrides_and_scrubs_seed(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(seal, "TEE_SOCKET", str(tmp_path / "no-tee.sock"))
    base = _clean_prod_env()
    with patch.dict(entry.os.environ, base, clear=True):
        # Inject forbidden VALUN_L1_ANCHOR_MODE=off -> fails closed before State/supervise
        entry.os.environ["VALUN_L1_ANCHOR_MODE"] = "off"
        with patch.object(entry, "State") as state_cls, patch.object(entry, "supervise") as sup:
            with pytest.raises(entry.ForbiddenEnvOverrideError, match="VALUN_L1_ANCHOR_MODE"):
                entry.main()
            state_cls.assert_not_called()
            sup.assert_not_called()

    with patch.dict(entry.os.environ, _clean_prod_env(VALUN_NODE_SEED="aa" * 32), clear=True):
        with patch.object(entry, "State") as state_cls, patch.object(entry, "supervise") as sup:
            with pytest.raises(entry.ForbiddenEnvOverrideError, match="VALUN_NODE_SEED"):
                entry.main()
            # Even after raising, VALUN_NODE_SEED must be scrubbed from os.environ.
            assert "VALUN_NODE_SEED" not in entry.os.environ
            state_cls.assert_not_called()
            sup.assert_not_called()

    with patch.dict(entry.os.environ, _clean_prod_env(VALUN_PUBLIC_PREVIEW_ONLY="1"), clear=True):
        with pytest.raises(entry.ForbiddenEnvOverrideError, match="VALUN_PUBLIC_PREVIEW_ONLY"):
            entry.main()

    with patch.dict(entry.os.environ, _clean_prod_env(VALUN_OWNER_COLD_PUBKEY_HEX="02" + "11" * 32), clear=True):
        with pytest.raises(entry.ForbiddenEnvOverrideError, match="VALUN_OWNER_COLD_PUBKEY_HEX"):
            entry.main()


def test_main_production_pins_owner_cold_pubkey_and_origin_tls(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(seal, "TEE_SOCKET", str(tmp_path / "no-tee.sock"))
    captured: list[tuple[bool, list[str], str]] = []

    def fake_supervise(state, command, ram, tls_mode):
        captured.append((state is not None, list(command), tls_mode))
        return 0

    with patch.dict(entry.os.environ, _clean_prod_env(), clear=True):
        with patch.object(entry, "ram_directory", return_value=tmp_path), \
                patch.object(entry, "State", return_value=Mock()) as state_cls, \
                patch.object(entry, "supervise", side_effect=fake_supervise):
            assert entry.main() == 0

    state_cls.assert_called_once_with(tmp_path / "valun.db", URL, WIF, KEY)
    assert len(captured) == 1
    is_prod, command, tls_mode = captured[0]
    assert is_prod is True
    assert tls_mode == "origin"
    idx = command.index("--owner-pubkey")
    assert command[idx + 1] == OWNER_TREASURY_PUBKEY_HEX
    assert command[command.index("--name") + 1] == "valun-enclave"
    assert command[command.index("--public-url") + 1] == URL


def test_main_nonprod_dev_mode_still_boots_with_tls_off(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(seal, "TEE_SOCKET", str(tmp_path / "no-tee.sock"))
    captured: list[tuple[bool, str]] = []

    def fake_supervise(state, command, ram, tls_mode):
        captured.append((state is not None, tls_mode))
        return 0

    dev_env = {
        "PATH": "/usr/bin",
        "VALUN_NODE_NAME": "local-dev",
        "VALUN_PUBLIC_URL": "http://127.0.0.1:8080",
        "VALUN_PUBLIC_PREVIEW_ONLY": "1",
    }
    with patch.dict(entry.os.environ, dev_env, clear=True):
        with patch.object(entry, "ram_directory", return_value=tmp_path), \
                patch.object(entry, "supervise", side_effect=fake_supervise):
            assert entry.main() == 0
    assert captured == [(False, "off")]


def test_supervise_production_isolates_child_envs_and_pins_l1_and_audience(monkeypatch, tmp_path: Path):
    state = Mock(seed=SEED, audience=WIF, bucket=BUCKET)
    handlers: dict[int, object] = {}
    children: list[tuple[list[str], dict[str, str]]] = []

    def spawn(command, env, **kwargs):
        children.append((list(command), dict(env)))
        if len(children) == 2:
            handlers[entry.signal.SIGTERM](entry.signal.SIGTERM, None)
        return Mock(poll=Mock(return_value=None))

    monkeypatch.setattr(entry.signal, "signal", handlers.__setitem__)
    monkeypatch.setattr(entry.subprocess, "Popen", spawn)

    # Even if hostile vars somehow existed in os.environ when supervise() is invoked directly,
    # production supervise() MUST strip them and enforce pinned values on children.
    polluted = _clean_prod_env(
        VALUN_NODE_SEED="ff" * 32,
        VALUN_L1_ANCHOR_MODE="off",
        VALUN_L1_VAULT_NFT_ID="00" * 32,
        VALUN_L1_MIN_CONFIRMATIONS="1",
        VALUN_PUBLIC_PREVIEW_ONLY="1",
        VALUN_ATTESTATION_AUDIENCE="https://evil.example",
        VALUN_OWNER_COLD_PUBKEY_HEX="02" + "11" * 32,
        VALUN_ALLOW_LEGACY_VALUNENC1="1",
        VALUN_ALLOW_SYNTHETIC_NIPOPOW="1",
        VALUN_OPERATOR_TOKEN="leaked-token",
        VALUN_ERGO_MAINNET_PRIMARY="http://169.254.169.254",
        HTTPS_PROXY="http://127.0.0.1:9999",
        SSL_CERT_FILE="/tmp/rogue.pem",
        LD_PRELOAD="/tmp/evil.so",
        VALUN_KEEPER_INTERVAL_SEC="180",
    )
    with patch.dict(entry.os.environ, polluted, clear=True), \
            patch.object(seal, "access_token", return_value="tok"), \
            patch.object(seal, "gcs_read", side_effect=[(b"dek-kms", 1), (b"cert-enc", 2), (b"key-enc", 3)]), \
            patch.object(seal, "kms_decrypt_seed", return_value=DEK), \
            patch.object(seal, "unseal_bytes_aesgcm", side_effect=[b"CERT-PEM", b"KEY-PEM"]):
        assert entry.supervise(state, ["python", "-I", "-m", "valun_core"], tmp_path, "origin") == 0

    assert len(children) == 2
    caddy_cmd, caddy_env = children[0]
    node_cmd, node_env = children[1]

    assert caddy_cmd == ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
    assert caddy_env["VALUN_TLS_DOMAIN"] == "enclave.valun.tech"
    assert caddy_env["VALUN_ORIGIN_CERT"] == str(tmp_path / "origin.cert")
    assert caddy_env["VALUN_ORIGIN_KEY"] == str(tmp_path / "origin.key")
    for leaked in (
        "VALUN_NODE_SEED",
        "VALUN_KMS_KEY_RESOURCE",
        "VALUN_WIF_AUDIENCE",
        "VALUN_L1_ANCHOR_MODE",
        "VALUN_PUBLIC_PREVIEW_ONLY",
        "VALUN_OPERATOR_TOKEN",
        "HTTPS_PROXY",
        "SSL_CERT_FILE",
        "LD_PRELOAD",
    ):
        assert leaked not in caddy_env, f"{leaked} leaked into Caddy environment"

    assert node_cmd == ["python", "-I", "-m", "valun_core"]
    assert node_env["VALUN_ENCLAVE_MODE"] == "1"
    assert node_env["VALUN_TRUST_LOCAL_PROXY_HEADER"] == "1"
    assert node_env["VALUN_NODE_SEED"] == SEED.hex()
    assert node_env["VALUN_L1_ANCHOR_MODE"] == "strict"
    assert node_env["VALUN_L1_VAULT_NFT_ID"] == CANONICAL_MAINNET_DARK_BANK_NFT_ID
    assert node_env["VALUN_L1_MIN_CONFIRMATIONS"] == "2"
    assert node_env["VALUN_ATTESTATION_AUDIENCE"] == URL
    assert node_env["VALUN_KEEPER_INTERVAL_SEC"] == "180"
    for leaked in (
        "VALUN_PUBLIC_PREVIEW_ONLY",
        "VALUN_OWNER_COLD_PUBKEY_HEX",
        "VALUN_ALLOW_LEGACY_VALUNENC1",
        "VALUN_ALLOW_SYNTHETIC_NIPOPOW",
        "VALUN_OPERATOR_TOKEN",
        "VALUN_ERGO_MAINNET_PRIMARY",
        "VALUN_KMS_KEY_RESOURCE",
        "VALUN_WIF_AUDIENCE",
        "HTTPS_PROXY",
        "SSL_CERT_FILE",
        "LD_PRELOAD",
    ):
        assert leaked not in node_env, f"{leaked} leaked into node child environment"


def test_state_direct_guards_reject_legacy_downgrade_and_bad_locations(tmp_path: Path):
    for key in ("VALUN_ALLOW_LEGACY_VALUNENC1", "valun_allow_legacy_valunenc1"):
        with patch.dict(
            entry.os.environ,
            {"VALUN_SEALED_STATE_GCS_BUCKET": BUCKET, key: "1"},
            clear=True,
        ):
            with pytest.raises(entry.ForbiddenEnvOverrideError, match="VALUN_ALLOW_LEGACY_VALUNENC1"):
                entry.State(tmp_path / "valun.db", URL, WIF, KEY)

    for bad_obj in ("seed.kms.bin", "origin/cert.enc", "../escape.db.enc", "/etc/passwd", ""):
        with patch.dict(
            entry.os.environ,
            {"VALUN_SEALED_STATE_GCS_BUCKET": BUCKET, "VALUN_SEALED_STATE_OBJECT": bad_obj},
            clear=True,
        ):
            with pytest.raises(ValueError, match="Invalid state location"):
                entry.State(tmp_path / "valun.db", URL, WIF, KEY)

    for bad_bucket in ("", "BAD_BUCKET", "bucket..traversal", "a/b"):
        with patch.dict(
            entry.os.environ,
            {"VALUN_SEALED_STATE_GCS_BUCKET": bad_bucket},
            clear=True,
        ):
            with pytest.raises(ValueError, match="Invalid state location"):
                entry.State(tmp_path / "valun.db", URL, WIF, KEY)


# ---------------------------------------------------------------------------
# 4. Zero third-party runtime dependencies AST gate on hardened enclave files
# ---------------------------------------------------------------------------


def test_enclave_lockdown_modules_zero_third_party_imports_ast():
    allowed = set(sys.stdlib_module_names) | {"valun_core", "enclave"}
    for rel in ("enclave/enclave_entrypoint.py", "enclave/verify_reproducible.py"):
        path = REPO_ROOT / rel
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in allowed, f"Third-party import {top!r} in {rel}"
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    assert top in allowed, f"Third-party import {top!r} in {rel}"
