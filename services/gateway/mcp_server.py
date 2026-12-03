"""MCP server (streamable HTTP) in front of the gateway pipeline.

- Low-level MCP Server: every tools/call reaches our handler, including names we
  never advertised, so forbidden calls are refused *and audited* by the pipeline.
- tools/list shows only the tools the caller's policy allows.
- Every HTTP request needs a valid agent bearer token (401 otherwise).
- The job id comes from the `X-Job-Id` header, set by the worker per job.
- Stateless HTTP + JSON responses: no server-side sessions to hijack.
"""

import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

import anyio
import mcp_types as types
from mcp.server.lowlevel.server import Server
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from services.gateway.pipeline import Gateway
from services.gateway.results import Denial, GatewayResult, Success, ToolError
from services.gateway.tools import TOOLS

log = logging.getLogger("gateway.mcp")

# Tool arguments are small (a draft bill with 200 lines is ~60 KB). The SDK default is 4 MB.
MAX_BODY_BYTES = 256 * 1024

FORMAT_NOTE = ' Money, quantities and dates are JSON strings, e.g. "1210.00", "2026-11-01".'


def _bearer(headers: Any) -> str | None:
    value = headers.get("authorization") if headers is not None else None
    if not value or not value.startswith("Bearer "):
        return None
    return str(value.removeprefix("Bearer ").strip()) or None


def _to_mcp(result: GatewayResult) -> types.CallToolResult:
    body: dict[str, Any]
    if isinstance(result, Success):
        body, is_error = {"data": result.data}, False
    elif isinstance(result, Denial):
        body = {"error": result.code, "message": result.message}
        if result.approval_id:
            body["approval_id"] = result.approval_id
        if result.fields is not None:
            body["fields"] = result.fields
        is_error = True
    else:
        assert isinstance(result, ToolError)  # noqa: S101  # exhaustive union; not a security check
        body, is_error = {"error": result.code, "message": result.message}, True
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(body, sort_keys=True))],
        is_error=is_error,
    )


class _BodyLimit:
    """ASGI middleware: read the whole request body (it is small) and refuse it above the limit.

    Runs before authentication, so an unauthenticated client cannot make the server
    parse a large body either. Also covers chunked uploads without Content-Length.
    """

    def __init__(self, app: ASGIApp, limit: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.limit):
            await self._too_large(scope, receive, send)
            return
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.limit:
                await self._too_large(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        sent = False

        async def replay() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _too_large(scope: Scope, receive: Receive, send: Send) -> None:
        log.warning("request_too_large path=%s", scope.get("path", "")[:64])
        await JSONResponse({"error": "request_too_large"}, status_code=413)(scope, receive, send)


class _RequireAgentToken:
    """ASGI middleware: /mcp needs a token that maps to a known agent. Failures are audited."""

    def __init__(self, app: ASGIApp, gateway: Gateway) -> None:
        self.app = app
        self.gateway = gateway

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"].startswith("/mcp"):
            request = Request(scope)
            if self.gateway.agents.authenticate(_bearer(request.headers)) is None:
                await anyio.to_thread.run_sync(self.gateway.record_auth_failure, "(mcp)")
                response = JSONResponse(
                    {"error": "unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def build_mcp_app(
    gateway: Gateway,
    allowed_hosts: list[str],
    health: Callable[[], Awaitable[bool]] | None = None,
) -> Starlette:
    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        agent = gateway.agents.authenticate(_bearer(ctx.request.headers if ctx.request else None))
        if agent is None:
            return types.ListToolsResult(tools=[])
        tools = [
            types.Tool(
                name=name,
                description=TOOLS[name].description + FORMAT_NOTE,
                input_schema=TOOLS[name].args_model.model_json_schema(),
            )
            for name, tp in agent.policy.policy.tools.items()
            if tp.effect != "forbid" and name in TOOLS
        ]
        return types.ListToolsResult(tools=tools)

    async def call_tool(ctx: Any, params: Any) -> types.CallToolResult:
        headers = ctx.request.headers if ctx.request else None
        token = _bearer(headers)
        job_id = headers.get("x-job-id") if headers is not None else None
        args = params.arguments if params.arguments is not None else {}
        result = await anyio.to_thread.run_sync(
            lambda: gateway.handle(token=token, tool=str(params.name), args=args, job_id=job_id)
        )
        return _to_mcp(result)

    async def health_route(_: Request) -> JSONResponse:
        ok = await health() if health else True
        return JSONResponse({"status": "ok" if ok else "degraded"}, status_code=200 if ok else 503)

    server: Server[Any] = Server("agent-gateway", on_list_tools=list_tools, on_call_tool=call_tool)
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        host="0.0.0.0",  # noqa: S104  # container-internal; Host header still checked below
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=allowed_hosts, allowed_origins=[]
        ),
        custom_starlette_routes=[Route("/health", health_route)],
    )
    app.add_middleware(_RequireAgentToken, gateway=gateway)
    app.add_middleware(_BodyLimit)  # added last = runs first
    return app
