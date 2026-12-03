"""gateway-approver (D-064): runs human-approved actions. `uvicorn ...approver_app:create_app --factory`.

The same gateway code as the agent-facing gateway, but:
  - on backend_net only: no agent has a network route to it;
  - no agent can authenticate (policy-only registry);
  - it alone holds the ledger approver token;
  - its API is for the console, protected by APPROVER_API_TOKEN.

POST /approvals/{id}/execute  Gateway.execute_approved: re-checks status, expiry, the
                              current policy, the binding hash and the kill switch, then
                              consumes the approval once and runs the action. Audited.
POST /approvals/{id}/decision write the human's decision (read from the approval row) to the
                              audit chain, once. Execute does this first by itself (D-069).
GET  /approvals/{id}/context  the supplier and (for a posting) the bill, for display.
                              No bank data.
GET  /health
"""

import hmac
import logging
import os
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import create_engine, text
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from services.gateway.adapters.base import BillInfo
from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.config import app_url
from services.gateway.identity import AgentRegistry
from services.gateway.pipeline import Gateway, GatewaySettings
from services.gateway.policy import PolicyError, load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.results import Denial, Success, ToolError
from services.gateway.store_pg import PgApprovalStore, PgAuditSink, PgKillSwitch
from services.gateway.tools import Args
from shared.logs import setup_logging

log = logging.getLogger("gateway-approver")

MIN_TOKEN_LENGTH = 32


class NoVaultResolver:
    """gateway-approver holds no vault key. A tool that needs a token resolved fails closed."""

    def resolve(
        self, tool: str, args: Args, allowed_fields: tuple[str, ...], job_id: str | None
    ) -> Args:
        if allowed_fields:
            raise RuntimeError(f"{tool} needs vault resolution; not available here")
        return args


def _plain(d: dict[str, Any]) -> dict[str, Any]:
    return {k: (f"{v:.2f}" if isinstance(v, Decimal) else v) for k, v in d.items()}


def build_approver_app(
    gateway: Gateway, reader: Any, *, api_token: str, health: Callable[[], bool]
) -> Starlette:
    if len(api_token) < MIN_TOKEN_LENGTH:
        raise RuntimeError(f"APPROVER_API_TOKEN must be at least {MIN_TOKEN_LENGTH} characters")
    expected = api_token.encode()

    def authorised(request: Request) -> bool:
        header = request.headers.get("authorization", "")
        scheme, _, given = header.partition(" ")
        return scheme == "Bearer" and hmac.compare_digest(given.encode(), expected)

    def unauthorised() -> JSONResponse:
        return JSONResponse({"error": "unauthorised"}, status_code=401)

    async def execute(request: Request) -> JSONResponse:
        if not authorised(request):
            return unauthorised()
        aid = str(request.path_params["aid"])[:64]
        rec = gateway.approvals.get(aid)
        # No audit record of who approved, no execution (D-069).
        if rec is not None and rec.status == "approved" and not gateway.record_decision(aid):
            return JSONResponse({"result": "audit_unavailable"})
        result = gateway.execute_approved(aid)  # never raises; audited inside
        if isinstance(result, Success):
            return JSONResponse({"result": "ok", "data": result.data})
        if isinstance(result, ToolError):
            return JSONResponse({"result": "backend_error", "code": result.code})
        assert isinstance(result, Denial)  # noqa: S101  # exhaustive union
        return JSONResponse({"result": result.code})

    async def decision(request: Request) -> JSONResponse:
        if not authorised(request):
            return unauthorised()
        aid = str(request.path_params["aid"])[:64]
        return JSONResponse({"recorded": gateway.record_decision(aid)})

    async def context(request: Request) -> JSONResponse:
        if not authorised(request):
            return unauthorised()
        rec = gateway.approvals.get(str(request.path_params["aid"])[:64])
        if rec is None:
            return JSONResponse({"error": "not_found"}, status_code=404)
        bill: BillInfo | None = None
        supplier_id: Any = rec.args.get("supplier_id")
        try:
            if rec.tool == "request_bill_posting":
                bill = reader.get_bill(int(rec.args["bill_id"]))
                supplier_id = bill.supplier_id if bill else None
            supplier = reader.get_supplier(int(supplier_id)) if supplier_id is not None else None
        except Exception as e:  # backend down: show the page without context
            log.warning("context_unavailable approval=%s error=%s", rec.id, type(e).__name__)
            return JSONResponse({"error": "backend_unavailable"}, status_code=503)
        return JSONResponse(
            {
                "supplier": asdict(supplier) if supplier else None,
                "bill": _plain(asdict(bill)) if bill else None,
            }
        )

    async def health_route(_: Request) -> JSONResponse:
        ok = health()
        return JSONResponse(
            {"status": "ok" if ok else "unavailable"}, status_code=200 if ok else 503
        )

    return Starlette(
        routes=[
            Route("/health", health_route),
            Route("/approvals/{aid}/execute", execute, methods=["POST"]),
            Route("/approvals/{aid}/decision", decision, methods=["POST"]),
            Route("/approvals/{aid}/context", context),
        ]
    )


def create_app() -> Starlette:
    setup_logging("gateway-approver")
    env = os.environ
    if "LEDGER_TOKEN_FINANCE" in env:
        raise RuntimeError("gateway-approver must never hold a finance_admin ledger token")
    names = [n.strip() for n in env.get("GATEWAY_AGENTS", "").split(",") if n.strip()]
    if not names:
        raise PolicyError("GATEWAY_AGENTS is empty")
    policy_dir = Path(env.get("GATEWAY_POLICY_DIR", "policies"))
    registry = AgentRegistry.policies_only(
        {n: load_policy(policy_dir / f"{n}.yaml") for n in names}
    )
    engine = create_engine(app_url(), pool_pre_ping=True)
    http = httpx.Client(base_url=env.get("LEDGER_URL", "http://ledger:8000"), timeout=10.0)
    adapter = LedgerAdapter(
        http, agent_token=env["LEDGER_TOKEN_AGENT"], approver_token=env["LEDGER_TOKEN_APPROVER"]
    )
    gateway = Gateway(
        agents=registry,
        adapter=adapter,
        audit=PgAuditSink(engine),
        kill_switch=PgKillSwitch(engine),
        rate_limiter=MemoryRateLimiter(clock=lambda: datetime.now(UTC)),
        approvals=PgApprovalStore(engine),
        resolver=NoVaultResolver(),
        settings=GatewaySettings(),
    )

    def db_ok() -> bool:
        try:
            with engine.connect() as c:
                c.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    return build_approver_app(gateway, adapter, api_token=env["APPROVER_API_TOKEN"], health=db_ok)
