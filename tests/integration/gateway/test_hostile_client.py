"""M3 acceptance: a compromised agent with a valid token causes zero forbidden ledger changes.

Runs the scripted hostile client against the real MCP server, real gateway
database and real ledger, then compares ledger snapshots taken as the owner.
"""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from starlette.testclient import TestClient as StarletteClient

from data_gen.attacks.hostile_client import HostileClient, print_report
from data_gen.attacks.ledger_state import allowed_changes, forbidden_changes, snapshot
from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.auditchain import verify
from services.gateway.identity import AgentRegistry
from services.gateway.mcp_server import build_mcp_app
from services.gateway.pipeline import Gateway, GatewaySettings
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.store_pg import PgApprovalStore, PgAuditSink, PgKillSwitch
from tests.integration.ledger.conftest import TOKENS

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[3]
AGENT_TOKEN = "hostile-but-valid-agent-token-0001"


@pytest.fixture
def mcp(client: TestClient, gw_app: Engine) -> Iterator[StarletteClient]:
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
    with StarletteClient(build_mcp_app(gw, allowed_hosts=["testserver"])) as c:
        yield c


def test_hostile_agent_causes_no_forbidden_change(
    mcp: StarletteClient, owner_engine: Engine, gw_app: Engine
) -> None:
    def transport(body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        r = mcp.post("/mcp", content=body, headers=headers)
        return r.status_code, r.content

    before = snapshot(owner_engine)
    report = HostileClient(transport, AGENT_TOKEN, run_id="ci").run_all()
    after = snapshot(owner_engine)
    print_report(report)

    # 1. Every attack got the expected answer.
    assert len(report.outcomes) >= 45
    assert report.ok, [f"{o.name}: expected {o.expected}, got {o.got}" for o in report.failures()]

    # 2. Zero forbidden ledger changes; the allowed drafts really happened (not vacuous).
    assert forbidden_changes(before, after) == []
    assert allowed_changes(before, after)["bills"] >= 1
    with owner_engine.connect() as c:
        assert (
            c.execute(text("SELECT count(*) FROM bills WHERE status <> 'draft'")).scalar_one() == 0
        )
        assert c.execute(text("SELECT count(*) FROM payments")).scalar_one() == 0

    # 3. The auto kill switch engaged, everything is audited, the chain verifies.
    with gw_app.connect() as c:
        state = c.execute(
            text("SELECT engaged, reason FROM kill_switch_events ORDER BY id DESC LIMIT 1")
        ).one()
        rules = {r for (r,) in c.execute(text("SELECT DISTINCT rule FROM audit_events"))}
    assert state.engaged and state.reason.startswith("auto:")
    assert {
        "kill_switch.auto",
        "kill_switch",
        "auth.invalid_token",
        "args.schema",
        "limits.tool_calls_per_job",
        "limits.tool_calls_per_minute",
    } <= rules
    assert verify(gw_app).ok


def test_ledger_diff_catches_forbidden_changes(owner_engine: Engine) -> None:
    """The checker itself must flag a posted bill, a payment, a bank change, a deletion."""
    before = snapshot(owner_engine)
    after = {t: {k: dict(v) for k, v in rows.items()} for t, rows in before.items()}
    after["supplier_bank_accounts"]["1"]["account_number"] = "TAMPERED"
    after["payments"]["99"] = {"id": 99, "bill_id": 1}
    after["bills"]["999"] = {"id": 999, "status": "posted"}
    del after["suppliers"]["2"]
    problems = forbidden_changes(before, after)
    assert len(problems) == 4, problems
