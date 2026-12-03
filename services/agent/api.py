"""Agent container HTTP entry point: POST /run (one job), GET /health.

Untrusted container on agent_net only. It holds its own gateway token and the
shared dispatcher token; no database or ledger credentials.

  uvicorn services.agent.api:create_app --factory
"""

import hmac
import logging
import os
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import FastAPI, Header, HTTPException

from services.agent.contract import RunRequest, RunResult
from services.agent.gateway_client import GatewayClient
from services.agent.providers import build_router, load_models_config
from services.agent.worker import AgentWorker
from shared.logs import setup_logging

log = logging.getLogger("agent")


CONFIG = Path(__file__).resolve().parents[2] / "config" / "models.yaml"


def worker_from_env(env: dict[str, str]) -> AgentWorker:
    """AGENT_MODEL=fake: deterministic stand-in (CI, no keys). rules: rules-only baseline,
    no model. router: real providers from config/models.yaml. AGENT_RULES_FIRST=0/1
    overrides the config."""
    gateway = GatewayClient.over_http(
        env.get("GATEWAY_URL", "http://gateway:8000/mcp"), env["GATEWAY_TOKEN_INVOICE_CLERK"]
    )
    mode = env.get("AGENT_MODEL", "fake")
    override = env.get("AGENT_RULES_FIRST") or None  # empty = use the config
    if mode == "fake":
        from services.agent.fake_model import fake_invoice_model

        return AgentWorker(gateway, fake_invoice_model(), rules_first=override == "1")
    if mode == "rules":  # baseline for comparison: no model at all
        return AgentWorker(gateway, None, rules_first=True)
    if mode != "router":
        raise RuntimeError("AGENT_MODEL must be 'fake', 'rules' or 'router'")
    cfg = load_models_config(Path(env.get("AGENT_MODELS_CONFIG", str(CONFIG))))
    rules_first = cfg.rules_first if override is None else override == "1"
    log.info(
        "agent_models providers=%s rules_first=%s",
        ",".join(f"{p.name}:{p.model}" for p in cfg.providers),
        rules_first,
    )
    return AgentWorker(
        gateway,
        build_router(cfg, env),
        rules_first=rules_first,
        max_document_chars=cfg.max_document_chars,
    )


def create_app(worker: AgentWorker | None = None, run_token: str | None = None) -> FastAPI:
    setup_logging("agent")
    if worker is None:
        worker = worker_from_env(dict(os.environ))
    token = run_token if run_token is not None else os.environ["AGENT_RUN_TOKEN"]
    if not token or token.startswith("change-me"):
        raise RuntimeError("AGENT_RUN_TOKEN is missing or a placeholder")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/ready")
    def ready() -> dict[str, str]:
        """Ready = the gateway answers. The dispatcher does not claim jobs until then."""
        url = os.environ.get("GATEWAY_HEALTH_URL", "http://gateway:8000/health")
        try:
            ok = httpx.get(url, timeout=1.5).status_code == 200
        except httpx.HTTPError:
            ok = False
        if not ok:
            raise HTTPException(503, "gateway not reachable")
        return {"status": "ready"}

    @app.post("/run")
    async def run(
        req: RunRequest, authorization: Annotated[str | None, Header()] = None
    ) -> RunResult:
        given = (authorization or "").removeprefix("Bearer ")
        if not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "unauthorized")
        return await worker.run(req)

    return app
