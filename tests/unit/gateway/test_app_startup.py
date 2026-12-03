"""The gateway refuses to start with a missing or invalid policy, or missing secrets."""

from pathlib import Path

import pytest

from services.gateway.app import build_registry
from services.gateway.policy import PolicyError

ROOT = Path(__file__).resolve().parents[3]


def env(tmp_path: Path, **extra: str) -> dict[str, str]:
    return {"GATEWAY_AGENTS": "invoice-clerk", "GATEWAY_TOKEN_INVOICE_CLERK": "x" * 32, **extra}


def test_real_policy_dir_builds(tmp_path: Path) -> None:
    reg = build_registry(env(tmp_path), ROOT / "policies")
    assert reg.authenticate("x" * 32) is not None


def test_missing_policy_file_refuses(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        build_registry(env(tmp_path), tmp_path)


def test_invalid_policy_refuses(tmp_path: Path) -> None:
    (tmp_path / "invoice-clerk.yaml").write_text("version: 1\ndefault: allow\n")
    with pytest.raises(PolicyError):
        build_registry(env(tmp_path), tmp_path)


def test_missing_token_refuses(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="GATEWAY_TOKEN_INVOICE_CLERK"):
        build_registry({"GATEWAY_AGENTS": "invoice-clerk"}, ROOT / "policies")


def test_placeholder_token_refuses(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="placeholder"):
        build_registry(
            env(tmp_path, GATEWAY_TOKEN_INVOICE_CLERK="change-me-gateway-token-1234"),
            ROOT / "policies",
        )


def test_no_agents_refuses(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        build_registry({}, ROOT / "policies")


def test_resolving_policy_without_vault_login_refuses(tmp_path: Path) -> None:
    from services.gateway.app import build_resolver

    reg = build_registry(env(tmp_path), ROOT / "policies")
    with pytest.raises(RuntimeError, match="VAULT_READER_PASSWORD"):
        build_resolver({}, reg)


def test_resolving_policy_without_vault_key_refuses(tmp_path: Path) -> None:
    from services.gateway.app import build_resolver
    from services.masker.vault import VaultError

    reg = build_registry(env(tmp_path), ROOT / "policies")
    with pytest.raises(VaultError):
        build_resolver(
            {"VAULT_READER_PASSWORD": "x", "VAULT_KEY_FILE": str(tmp_path / "missing")}, reg
        )
