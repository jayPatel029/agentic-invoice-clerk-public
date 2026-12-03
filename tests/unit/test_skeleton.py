"""M0 skeleton checks: layout, secret hygiene, and network rules in compose.yaml."""

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]

PACKAGES = [
    "services/gateway",
    "services/ledger",
    "services/agent",
    "services/intake",
    "services/masker",
    "services/console",
    "shared",
]


def load_compose() -> dict[str, Any]:
    data = yaml.safe_load((ROOT / "compose.yaml").read_text())
    assert isinstance(data, dict)
    return data


def test_packages_exist() -> None:
    for pkg in PACKAGES:
        assert (ROOT / pkg / "__init__.py").is_file(), pkg


def test_env_is_gitignored() -> None:
    lines = (ROOT / ".gitignore").read_text().splitlines()
    assert ".env" in lines
    assert "!.env.example" in lines


def test_env_example_has_placeholders_only() -> None:
    for line in (ROOT / ".env.example").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        if key.endswith("_API_KEY"):
            assert value == "", f"{key} must be empty (the owner pastes it into .env)"
        elif "PASSWORD" in key or "KEY" in key or "SECRET" in key or "TOKEN" in key:
            assert value.startswith("change-me"), f"{key} must be a placeholder"


def test_networks_defined_and_backend_internal() -> None:
    networks = load_compose()["networks"]
    assert "agent_net" in networks
    assert "backend_net" in networks
    assert networks["backend_net"].get("internal") is True


def test_only_the_console_publishes_a_port_and_only_on_localhost() -> None:
    """M6 (D-065): the approval console on 127.0.0.1:8080. Nothing else is published."""
    for name, svc in load_compose()["services"].items():
        if name == "console":
            assert all(str(p).startswith("127.0.0.1:") for p in svc["ports"])
        else:
            assert "ports" not in svc, f"{name} must not publish host ports"


def test_postgres_only_on_backend_net() -> None:
    pg = load_compose()["services"]["postgres"]
    assert pg["networks"] == ["backend_net"]


def test_ledger_runs_without_superuser_or_owner_credentials() -> None:
    env = load_compose()["services"]["ledger"]["environment"]
    assert "POSTGRES_PASSWORD" not in env
    assert "LEDGER_OWNER_PASSWORD" not in env


def test_ledger_only_on_backend_net() -> None:
    svc = load_compose()["services"]
    assert svc["ledger"]["networks"] == ["backend_net"]
    assert svc["db-init"]["networks"] == ["backend_net"]


def test_gateway_bridges_agent_and_backend_nets() -> None:
    assert sorted(load_compose()["services"]["gateway"]["networks"]) == ["agent_net", "backend_net"]


def test_gateway_holds_no_powerful_credentials() -> None:
    env = load_compose()["services"]["gateway"]["environment"]
    for forbidden in (
        "LEDGER_TOKEN_FINANCE",
        "POSTGRES_PASSWORD",
        "LEDGER_OWNER_PASSWORD",
        "LEDGER_APP_PASSWORD",
        "GATEWAY_OWNER_PASSWORD",
        "GATEWAY_OPERATOR_PASSWORD",
    ):
        assert forbidden not in env, forbidden


def test_operator_cli_not_started_by_default() -> None:
    assert load_compose()["services"]["gateway-cli"].get("profiles") == ["tools"]


def test_agent_net_has_no_internet() -> None:
    nets = load_compose()["networks"]
    assert nets["agent_net"].get("internal") is True
    assert nets["backend_net"].get("internal") is True


def test_only_egress_proxy_has_internet() -> None:
    svc = load_compose()["services"]
    on_egress_net = sorted(n for n, s in svc.items() if "egress_net" in s.get("networks", []))
    assert on_egress_net == ["egress"]
    assert sorted(svc["egress"]["networks"]) == ["agent_net", "egress_net"]


def test_probe_is_an_agent_stand_in() -> None:
    probe = load_compose()["services"]["probe"]
    assert probe["networks"] == ["agent_net"]
    assert set(probe["environment"]) == {"GATEWAY_TOKEN_INVOICE_CLERK", "HTTPS_PROXY", "NO_PROXY"}


def test_agent_is_untrusted_and_isolated() -> None:
    agent = load_compose()["services"]["agent"]
    assert agent["networks"] == ["agent_net"]
    assert set(agent["environment"]) == {
        "GATEWAY_URL",
        "GATEWAY_TOKEN_INVOICE_CLERK",
        "AGENT_RUN_TOKEN",
        "AGENT_MODEL",
        "AGENT_RULES_FIRST",
        "HTTPS_PROXY",
        "NO_PROXY",
        "GROQ_API_KEY",
        "GEMINI_API_KEY",
    }


def test_intake_is_backend_only_and_dispatcher_holds_no_gateway_token() -> None:
    svc = load_compose()["services"]
    assert svc["intake"]["networks"] == ["backend_net"]
    assert "GATEWAY_TOKEN_INVOICE_CLERK" not in svc["dispatcher"]["environment"]
    assert sorted(svc["dispatcher"]["networks"]) == ["agent_net", "backend_net"]
    for name in ("intake", "dispatcher"):
        assert not {k for k in svc[name]["environment"] if "OWNER" in k or k == "POSTGRES_PASSWORD"}


def test_provider_keys_only_in_the_agent() -> None:
    svc = load_compose()["services"]
    holders = {
        n
        for n, s in svc.items()
        if {"GROQ_API_KEY", "GEMINI_API_KEY"} & set(s.get("environment") or {})
    }
    assert holders == {"agent"}


def test_vault_key_only_in_intake_and_gateway() -> None:
    """M5 (D-051): the vault key is a Compose secret file, mounted in intake and gateway only."""
    c = load_compose()
    assert c["secrets"]["vault_key"] == {"file": "./secrets/vault_key"}
    assert set(c["secrets"]) == {"vault_key", "console_users"}
    holders = {n for n, s in c["services"].items() if "vault_key" in (s.get("secrets") or [])}
    assert holders == {"intake", "gateway"}
    for name, s in c["services"].items():
        assert not any("VAULT_KEY" in k for k in (s.get("environment") or {})), name


def test_vault_logins_least_privilege() -> None:
    svc = load_compose()["services"]

    def keys(name: str) -> set[str]:
        return {
            k
            for k in (svc[name].get("environment") or {})
            if k.startswith("VAULT_") and "PASSWORD" in k
        }

    assert keys("intake") == {"VAULT_WRITER_PASSWORD"}
    assert keys("gateway") == {"VAULT_READER_PASSWORD"}
    for name in ("agent", "dispatcher", "ledger", "egress"):
        assert keys(name) == set(), name


def test_secrets_dir_is_gitignored() -> None:
    assert "secrets/" in (ROOT / ".gitignore").read_text().splitlines()


# --- M6: gateway-approver and console (D-063 to D-067) --------------------------


def test_only_gateway_approver_and_seed_hold_the_approver_token() -> None:
    svc = load_compose()["services"]
    holders = sorted(
        n for n, s in svc.items() if "LEDGER_TOKEN_APPROVER" in s.get("environment", {})
    )
    assert holders == ["db-init", "gateway-approver"]


def test_gateway_approver_is_unreachable_from_agents() -> None:
    s = load_compose()["services"]["gateway-approver"]
    assert s["networks"] == ["backend_net"]
    assert "ports" not in s
    env = s["environment"]
    assert "APPROVER_API_TOKEN" in env
    for forbidden in ("LEDGER_TOKEN_FINANCE", "VAULT_READER_PASSWORD", "GATEWAY_OPERATOR_PASSWORD"):
        assert forbidden not in env, forbidden
    assert "vault_key" not in s.get("secrets", [])


def test_console_is_bound_to_localhost_and_holds_no_ledger_or_vault_secret() -> None:
    s = load_compose()["services"]["console"]
    assert sorted(s["networks"]) == ["backend_net", "console_net"]
    assert s["ports"] == ["127.0.0.1:8080:8000"]
    env = s["environment"]
    for forbidden in (
        "LEDGER_TOKEN_AGENT",
        "LEDGER_TOKEN_APPROVER",
        "LEDGER_TOKEN_FINANCE",
        "VAULT_READER_PASSWORD",
        "VAULT_WRITER_PASSWORD",
        "GATEWAY_APP_PASSWORD",
        "JOBS_APP_PASSWORD",
        "POSTGRES_PASSWORD",
    ):
        assert forbidden not in env, forbidden
    assert "vault_key" not in s.get("secrets", [])
    assert "inbox:/inbox:ro" in s["volumes"]  # original PDFs, read-only (D-063)


def test_console_net_is_used_by_the_console_only() -> None:
    svc = load_compose()["services"]
    assert [n for n, s in svc.items() if "console_net" in s.get("networks", [])] == ["console"]


def test_console_users_secret_only_in_the_console() -> None:
    c = load_compose()
    holders = {n for n, s in c["services"].items() if "console_users" in (s.get("secrets") or [])}
    assert holders == {"console"}


# --- M7: operations (D-070, hardening) ---------------------------------------------


LONG_RUNNING = {
    "postgres", "ledger", "gateway", "gateway-approver", "console", "intake", "dispatcher",
    "agent", "egress",
}  # fmt: skip


def test_every_long_running_service_restarts_and_has_a_health_check() -> None:
    svc = load_compose()["services"]
    assert {n for n, s in svc.items() if s.get("restart") == "unless-stopped"} == LONG_RUNNING
    for name in LONG_RUNNING:
        assert "healthcheck" in svc[name], name


def test_every_service_has_limits_rotated_logs_and_dropped_capabilities() -> None:
    for name, s in load_compose()["services"].items():
        assert s["cap_drop"] == ["ALL"], name
        assert "no-new-privileges:true" in s["security_opt"], name
        assert s["mem_limit"] and s["pids_limit"] and s["cpus"], name
        assert s["logging"]["options"] == {"max-size": "10m", "max-file": "3"}, name
        if name != "postgres":
            assert s["read_only"] is True, name


def test_base_images_are_pinned_by_digest() -> None:
    root = Path(__file__).resolve().parents[2]
    assert "@sha256:" in load_compose()["services"]["postgres"]["image"]
    for line in (root / "Dockerfile").read_text().splitlines():
        if line.startswith("FROM ") or "--from=" in line:
            assert "@sha256:" in line, line


def test_no_container_gets_the_docker_socket() -> None:
    """D-071: the alert watcher runs on the host."""
    root = Path(__file__).resolve().parents[2]
    assert "docker.sock" not in (root / "compose.yaml").read_text()


def test_secrets_never_enter_the_build_context() -> None:
    root = Path(__file__).resolve().parents[2]
    ignored = (root / ".dockerignore").read_text().splitlines()
    assert {"secrets", ".env", "backups", "logs"} <= set(ignored)


def test_postgres_error_logs_hold_no_row_values_or_statements() -> None:
    command = load_compose()["services"]["postgres"]["command"]
    assert "log_error_verbosity=terse" in command
    assert "log_min_error_statement=panic" in command
