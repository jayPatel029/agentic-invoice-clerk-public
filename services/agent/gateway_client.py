"""Minimal MCP (JSON-RPC over streamable HTTP) client for the gateway.

The agent's only door to business actions. Holds the agent's own gateway token
and nothing else. The job id travels in the X-Job-Id header.
"""

import itertools
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

Transport = Callable[[bytes, dict[str, str]], tuple[int, bytes]]

RETRYABLE = frozenset(
    {"rate_limited", "halted", "backend_unavailable", "audit_unavailable", "transport_error"}
)


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    message: str = ""
    approval_id: str | None = None

    @property
    def retryable(self) -> bool:
        return self.error in RETRYABLE


class GatewayClient:
    def __init__(self, transport: Transport, token: str) -> None:
        self._post = transport
        self._token = token
        self._ids = itertools.count(1)
        self.calls = 0

    @classmethod
    def over_http(cls, url: str, token: str, timeout: float = 20.0) -> "GatewayClient":
        import httpx

        http = httpx.Client(timeout=timeout)

        def transport(body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
            r = http.post(url, content=body, headers=headers)
            return r.status_code, r.content

        return cls(transport, token)

    def call(self, tool: str, args: dict[str, Any], job_id: str) -> ToolResult:
        self.calls += 1
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": next(self._ids),
                "method": "tools/call",
                "params": {"name": tool, "arguments": args},
            }
        ).encode()
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-06-18",
            "Authorization": f"Bearer {self._token}",
            "X-Job-Id": job_id,
        }
        try:
            status, raw = self._post(body, headers)
            if status != 200:
                return ToolResult(False, error="transport_error", message=f"http {status}")
            payload = json.loads(raw)
            result = payload["result"]
            out = json.loads(result["content"][0]["text"])
        except Exception as e:  # network, JSON, shape: all retryable at job level
            return ToolResult(False, error="transport_error", message=type(e).__name__)
        if not result.get("isError"):
            return ToolResult(True, data=out.get("data", {}))
        return ToolResult(
            False,
            error=str(out.get("error")),
            message=str(out.get("message", ""))[:200],
            approval_id=out.get("approval_id"),
        )
