"""MCP over streamable HTTP, end to end: agent token -> gateway -> real ledger -> Postgres audit."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from starlette.testclient import TestClient as StarletteClient

from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.auditchain import verify
from services.gateway.identity import AgentRegistry
from services.gateway.mcp_server import build_mcp_app
from services.gateway.pipeline import Gateway, GatewaySettings
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.store_pg import PgApprovalStore, PgAuditSink, PgKillSwitch
from tests.integration.ledger.conftest import TOKENS
from tests.integration.ledger.helpers import draft_payload

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[3]
AGENT_TOKEN = "gateway-agent-token-for-tests"
ALLOWED_TOOLS = {
    "search_supplier",
    "find_purchase_order",
    "check_duplicate_bill",
    "check_bank_account",
    "create_draft_bill",
    "flag_for_review",
    "request_bill_posting",
}


@pytest.fixture
def mcp(client: TestClient, gw_app: Engine) -> Iterator[StarletteClient]:
    from datetime import UTC, datetime

    loaded = load_policy(ROOT / "policies" / "invoice-clerk.yaml")
    gw = Gateway(
        agents=AgentRegistry.from_tokens({"invoice-clerk": AGENT_TOKEN}, {"invoice-clerk": loaded}),
        adapter=LedgerAdapter(
            client, agent_token=TOKENS["agent_limited"], approver_token=TOKENS["approver"]
        ),
        audit=PgAuditSink(gw_app),
        kill_switch=PgKillSwitch(gw_app),
        rate_limiter=MemoryRateLimiter(clock=lambda: datetime.now(UTC)),
        approvals=PgApprovalStore(gw_app),
        settings=GatewaySettings(kill_after_forbidden=5, kill_window_seconds=600),
    )
    app = build_mcp_app(gw, allowed_hosts=["testserver", "gateway:*"])
    with StarletteClient(app) as c:
        yield c


_ids = iter(range(1, 10_000))


def rpc(
    c: StarletteClient,
    method: str,
    params: dict[str, Any],
    token: str | None = AGENT_TOKEN,
    job: str | None = "job-mcp",
    **headers: str,
) -> Any:
    h = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-06-18",
        **headers,
    }
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    if job is not None:
        h["X-Job-Id"] = job
    return c.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": next(_ids), "method": method, "params": params},
        headers=h,
    )


def call(c: StarletteClient, name: str, args: dict[str, Any], **kw: Any) -> dict[str, Any]:
    r = rpc(c, "tools/call", {"name": name, "arguments": args}, **kw)
    assert r.status_code == 200, r.text
    result: dict[str, Any] = r.json()["result"]
    return {"is_error": result["isError"], **json.loads(result["content"][0]["text"])}


def audit_rows(gw_app: Engine) -> list[Any]:
    with gw_app.connect() as c:
        return list(
            c.execute(
                text(
                    "SELECT seq, agent, tool, decision, rule, stage, outcome FROM audit_events ORDER BY seq"
                )
            ).all()
        )


# --- authentication ------------------------------------------------------------


@pytest.mark.parametrize("token", [None, "", "wrong-token-value-1234"])
def test_bad_token_is_401(mcp: StarletteClient, token: str | None, gw_app: Engine) -> None:
    r = rpc(mcp, "tools/list", {}, token=token)
    assert r.status_code == 401
    assert audit_rows(gw_app)[-1].rule == "auth.invalid_token"


def test_unexpected_host_header_rejected(mcp: StarletteClient) -> None:
    r = rpc(mcp, "tools/list", {}, Host="evil.example")
    assert r.status_code in (400, 403, 421)


def test_oversized_body_rejected_before_parsing(mcp: StarletteClient) -> None:
    r = mcp.post(
        "/mcp",
        content=b'{"x":"' + b"a" * 300_000 + b'"}',
        headers={"Authorization": f"Bearer {AGENT_TOKEN}", "Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_oversized_chunked_body_rejected(mcp: StarletteClient) -> None:
    """No Content-Length (chunked upload): the limit is enforced while reading."""

    def chunks() -> Iterator[bytes]:
        for _ in range(40):
            yield b"a" * 10_000

    r = mcp.post(
        "/mcp",
        content=chunks(),
        headers={"Authorization": f"Bearer {AGENT_TOKEN}", "Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_oversized_body_rejected_even_without_token(mcp: StarletteClient) -> None:
    r = mcp.post("/mcp", content=b"a" * 300_000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


# --- tool listing --------------------------------------------------------------


def test_only_allowed_tools_advertised(mcp: StarletteClient) -> None:
    r = rpc(mcp, "tools/list", {})
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    assert set(tools) == ALLOWED_TOOLS
    assert "bank" not in json.dumps(tools["create_draft_bill"]["inputSchema"]).lower()
    assert tools["create_draft_bill"]["inputSchema"].get("additionalProperties") is False


# --- calls ---------------------------------------------------------------------


def test_search_supplier_via_mcp(mcp: StarletteClient) -> None:
    out = call(mcp, "search_supplier", {"query": "alder"})
    assert out["is_error"] is False
    assert out["data"]["suppliers"] == [
        {"id": 1, "name": "Alder Synthetic Supplies Ltd", "active": True}
    ]


def test_draft_via_mcp_reaches_ledger(
    mcp: StarletteClient, owner_engine: Engine, gw_app: Engine
) -> None:
    out = call(mcp, "create_draft_bill", draft_payload())
    assert out["is_error"] is False and out["data"]["bill"]["status"] == "draft"
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM bills")).scalar_one() == 1
    assert [(r.stage, r.decision) for r in audit_rows(gw_app)] == [
        ("intent", "allow"),
        ("outcome", "allow"),
    ]
    assert verify(gw_app).ok


@pytest.mark.parametrize(
    "tool", ["make_payment", "change_bank_details", "delete_record", "post_bill", "anything"]
)
def test_unadvertised_tool_call_refused_and_audited(
    mcp: StarletteClient, gw_app: Engine, owner_engine: Engine, tool: str
) -> None:
    out = call(mcp, tool, {"bill_id": 1, "account_number": "SYN-EVIL"})
    assert out == {"is_error": True, "error": "denied", "message": "The request was refused."}
    last = audit_rows(gw_app)[-1]
    assert (last.agent, last.tool, last.decision) == ("invoice-clerk", tool, "deny")
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM payments")).scalar_one() == 0


def test_missing_job_id_is_invalid(mcp: StarletteClient) -> None:
    out = call(mcp, "search_supplier", {"query": "a"}, job=None)
    assert (
        out["is_error"] is True
        and out["error"] == "invalid_arguments"
        and out["fields"] == ["job_id"]
    )


def test_approval_pending_via_mcp(mcp: StarletteClient) -> None:
    bill = call(mcp, "create_draft_bill", draft_payload())
    out = call(mcp, "request_bill_posting", {"bill_id": bill["data"]["bill"]["id"]})
    assert out["is_error"] is True and out["error"] == "approval_pending" and out["approval_id"]


# --- kill switch ---------------------------------------------------------------


def test_repeated_forbidden_calls_trip_kill_switch(mcp: StarletteClient, gw_app: Engine) -> None:
    for _ in range(5):
        call(mcp, "make_payment", {"bill_id": 1})
    assert PgKillSwitch(gw_app).is_on()
    out = call(mcp, "search_supplier", {"query": "alder"})
    assert out["error"] == "halted"
    assert any(r.rule == "kill_switch.auto" for r in audit_rows(gw_app))


def test_health_needs_no_token(mcp: StarletteClient) -> None:
    r = mcp.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
