"""Gateway service entry point: `uvicorn services.gateway.app:create_app --factory`.

Refuses to start if any policy is missing or invalid, if an agent token is
missing or a placeholder, if it is handed a finance_admin or approver ledger token
(approvals run in gateway-approver, D-064), or if a
policy resolves vault tokens and the vault key or login is missing.
"""

import logging
import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import anyio
import httpx
from sqlalchemy import create_engine, text
from starlette.applications import Starlette

from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.config import app_url
from services.gateway.identity import AgentRegistry
from services.gateway.mcp_server import build_mcp_app
from services.gateway.pipeline import Gateway, GatewaySettings
from services.gateway.policy import LoadedPolicy, PolicyError, load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.store_pg import PgApprovalStore, PgAuditSink, PgKillSwitch
from services.gateway.vault_resolver import VaultReaderStore, VaultTokenResolver
from shared.logs import setup_logging

log = logging.getLogger("gateway")


def build_registry(env: Mapping[str, str], policy_dir: Path) -> AgentRegistry:
    names = [n.strip() for n in env.get("GATEWAY_AGENTS", "").split(",") if n.strip()]
    if not names:
        raise PolicyError("GATEWAY_AGENTS is empty")
    tokens: dict[str, str] = {}
    policies: dict[str, LoadedPolicy] = {}
    for name in names:
        var = "GATEWAY_TOKEN_" + name.upper().replace("-", "_")
        token = env.get(var)
        if not token:
            raise PolicyError(f"{var} is not set")
        if token.startswith("change-me"):
            raise PolicyError(f"{var} is still a placeholder")
        tokens[name] = token
        policies[name] = load_policy(policy_dir / f"{name}.yaml")
    return AgentRegistry.from_tokens(tokens, policies)


def build_resolver(env: Mapping[str, str], registry: AgentRegistry) -> VaultTokenResolver | None:
    """A vault-backed resolver when any policy lists resolve_fields; fail closed otherwise."""
    needs = any(
        tp.resolve_fields
        for name in registry.names()
        if (agent := registry.by_name(name)) is not None
        for tp in agent.policy.policy.tools.values()
    )
    if not needs:
        return None
    from services.masker.config import KEY_FILE, reader_url
    from services.masker.vault import VaultCipher, VaultReader, load_key

    if not env.get("VAULT_READER_PASSWORD"):
        raise RuntimeError("a policy resolves vault tokens but VAULT_READER_PASSWORD is not set")
    key = load_key(Path(env.get("VAULT_KEY_FILE", str(KEY_FILE))))  # raises VaultError if missing
    reader = VaultReader(create_engine(reader_url(), pool_pre_ping=True), VaultCipher(key))
    return VaultTokenResolver(VaultReaderStore(reader))


def create_app() -> Starlette:
    setup_logging("gateway")
    env = os.environ
    if "LEDGER_TOKEN_FINANCE" in env:
        raise RuntimeError("the gateway must never hold a finance_admin ledger token")
    if env.get("LEDGER_TOKEN_APPROVER"):
        raise RuntimeError("only gateway-approver may hold the ledger approver token (D-064)")
    registry = build_registry(env, Path(env.get("GATEWAY_POLICY_DIR", "policies")))
    for name in registry.names():
        agent = registry.by_name(name)
        if agent is not None:
            log.info("policy_loaded agent=%s sha256=%s", name, agent.policy.sha256)

    resolver = build_resolver(env, registry)
    engine = create_engine(app_url(), pool_pre_ping=True)
    http = httpx.Client(base_url=env.get("LEDGER_URL", "http://ledger:8000"), timeout=10.0)
    gateway = Gateway(
        agents=registry,
        adapter=LedgerAdapter(http, agent_token=env["LEDGER_TOKEN_AGENT"]),
        audit=PgAuditSink(engine),
        kill_switch=PgKillSwitch(engine),
        rate_limiter=MemoryRateLimiter(clock=lambda: datetime.now(UTC)),
        approvals=PgApprovalStore(engine),
        resolver=resolver,
        settings=GatewaySettings(
            kill_after_forbidden=int(env.get("GATEWAY_KILL_AFTER_FORBIDDEN", "5")),
            kill_window_seconds=int(env.get("GATEWAY_KILL_WINDOW_SECONDS", "600")),
        ),
    )

    def db_ok() -> bool:
        try:
            with engine.connect() as c:
                c.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    async def health() -> bool:
        return await anyio.to_thread.run_sync(db_ok)

    hosts = [
        h.strip()
        for h in env.get("GATEWAY_ALLOWED_HOSTS", "gateway:*,localhost:*,127.0.0.1:*").split(",")
    ]
    return build_mcp_app(gateway, allowed_hosts=hosts, health=health)
