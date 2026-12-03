"""Approvals: bound to tool + args + record version, single use, expiring, human-decided."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.identity import AgentRegistry
from services.gateway.pipeline import Gateway
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.results import Denial, Success
from services.gateway.store_pg import PgApprovalStore, PgAuditSink, PgKillSwitch
from tests.integration.ledger.conftest import TOKENS
from tests.integration.ledger.helpers import draft_payload

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[3]
AGENT_TOKEN = "gateway-agent-token-for-tests"


@pytest.fixture
def gw(client: TestClient, gw_app: Engine) -> Gateway:
    loaded = load_policy(ROOT / "policies" / "invoice-clerk.yaml")
    return Gateway(
        agents=AgentRegistry.from_tokens({"invoice-clerk": AGENT_TOKEN}, {"invoice-clerk": loaded}),
        adapter=LedgerAdapter(
            client, agent_token=TOKENS["agent_limited"], approver_token=TOKENS["approver"]
        ),
        audit=PgAuditSink(gw_app),
        kill_switch=PgKillSwitch(gw_app),
        rate_limiter=MemoryRateLimiter(clock=lambda: datetime.now(UTC)),
        approvals=PgApprovalStore(gw_app),
    )


def call(gw: Gateway, tool: str, args: dict) -> object:  # type: ignore[type-arg]
    return gw.handle(token=AGENT_TOKEN, tool=tool, args=args, job_id="job-appr")


def park_posting(gw: Gateway) -> tuple[int, str]:
    bill = call(gw, "create_draft_bill", draft_payload())
    assert isinstance(bill, Success)
    r = call(gw, "request_bill_posting", {"bill_id": bill.data["bill"]["id"]})
    assert isinstance(r, Denial) and r.code == "approval_pending" and r.approval_id
    return bill.data["bill"]["id"], r.approval_id


def bill_status(owner_engine: Engine) -> str:
    with owner_engine.connect() as c:
        return str(c.execute(text("SELECT status FROM bills")).scalar_one())


def test_approved_posting_executes_once(
    gw: Gateway, gw_operator: Engine, owner_engine: Engine
) -> None:
    _, aid = park_posting(gw)
    PgApprovalStore(gw_operator).decide(aid, approve=True, by="human-reviewer")
    r = gw.execute_approved(aid)
    assert isinstance(r, Success) and r.data["bill"]["status"] == "posted"
    assert bill_status(owner_engine) == "posted"
    again = gw.execute_approved(aid)  # single use
    assert isinstance(again, Denial) and again.code == "denied"


def test_pending_or_rejected_does_not_execute(
    gw: Gateway, gw_operator: Engine, owner_engine: Engine
) -> None:
    _, aid = park_posting(gw)
    assert gw.execute_approved(aid).code == "denied"  # still pending
    PgApprovalStore(gw_operator).decide(aid, approve=False, by="human-reviewer")
    assert gw.execute_approved(aid).code == "denied"
    assert bill_status(owner_engine) == "draft"


def test_expired_approval_does_not_execute(
    gw: Gateway, gw_operator: Engine, gw_owner: Engine, owner_engine: Engine
) -> None:
    _, aid = park_posting(gw)
    PgApprovalStore(gw_operator).decide(aid, approve=True, by="human-reviewer")
    with gw_owner.begin() as c:
        c.execute(text("ALTER TABLE approvals DISABLE TRIGGER USER"))
        c.execute(
            text(
                "UPDATE approvals SET created_at = now() - interval '2 minutes', expires_at = now() - interval '1 minute' WHERE id = :i"
            ),
            {"i": aid},
        )
        c.execute(text("ALTER TABLE approvals ENABLE TRIGGER USER"))
    assert gw.execute_approved(aid).code == "denied"
    assert bill_status(owner_engine) == "draft"


def test_changed_record_invalidates_approval(
    gw: Gateway, gw_operator: Engine, owner_engine: Engine
) -> None:
    _, aid = park_posting(gw)
    PgApprovalStore(gw_operator).decide(aid, approve=True, by="human-reviewer")
    with owner_engine.begin() as c:  # the bill changes after the human approved it
        c.execute(text("UPDATE bills SET subtotal = 2000, tax = 420, total = 2420"))
    r = gw.execute_approved(aid)
    assert isinstance(r, Denial) and r.code == "denied"
    assert bill_status(owner_engine) == "draft"


def test_tampered_stored_args_invalidate_approval(
    gw: Gateway, gw_operator: Engine, gw_owner: Engine, owner_engine: Engine
) -> None:
    """Someone with DB access points an approved posting at a different draft bill."""
    _, aid = park_posting(gw)
    other = call(
        gw, "create_draft_bill", draft_payload(invoice_number="INV-002", source_sha256="c" * 64)
    )
    assert isinstance(other, Success)
    PgApprovalStore(gw_operator).decide(aid, approve=True, by="human-reviewer")
    with gw_owner.begin() as c:
        c.execute(text("ALTER TABLE approvals DISABLE TRIGGER USER"))
        c.execute(
            text("UPDATE approvals SET args = :a WHERE id = :i"),
            {"a": f'{{"bill_id":{other.data["bill"]["id"]}}}', "i": aid},
        )
        c.execute(text("ALTER TABLE approvals ENABLE TRIGGER USER"))
    assert gw.execute_approved(aid).code == "denied"
    with owner_engine.connect() as c:
        assert (
            c.execute(text("SELECT count(*) FROM bills WHERE status = 'posted'")).scalar_one() == 0
        )


def test_over_threshold_draft_created_after_approval(
    gw: Gateway, gw_operator: Engine, owner_engine: Engine
) -> None:
    body = draft_payload(
        po_id=None,
        subtotal="60000.00",
        tax="0.00",
        total="60000.00",
        lines=[
            {"description": "Big", "quantity": "1", "unit_price": "60000.00", "amount": "60000.00"}
        ],
    )
    r = call(gw, "create_draft_bill", body)
    assert isinstance(r, Denial) and r.code == "approval_pending" and r.approval_id
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM bills")).scalar_one() == 0
    PgApprovalStore(gw_operator).decide(r.approval_id, approve=True, by="human-reviewer")
    done = gw.execute_approved(r.approval_id)
    assert isinstance(done, Success) and done.data["bill"]["status"] == "draft"


def test_kill_switch_blocks_approved_execution(
    gw: Gateway, gw_operator: Engine, gw_app: Engine
) -> None:
    _, aid = park_posting(gw)
    PgApprovalStore(gw_operator).decide(aid, approve=True, by="human-reviewer")
    PgKillSwitch(gw_app).engage("test")
    assert gw.execute_approved(aid).code == "halted"


def test_gateway_role_cannot_approve(gw: Gateway, gw_app: Engine) -> None:
    _, aid = park_posting(gw)
    with pytest.raises(DBAPIError, match=r"permission denied|only an operator"):
        PgApprovalStore(gw_app).decide(aid, approve=True, by="agent")


def test_operator_cannot_mark_used_or_change_binding(gw: Gateway, gw_operator: Engine) -> None:
    _, aid = park_posting(gw)
    with gw_operator.begin() as c, pytest.raises(DBAPIError):
        c.execute(text("UPDATE approvals SET status = 'used' WHERE id = :i"), {"i": aid})
    with gw_operator.begin() as c, pytest.raises(DBAPIError, match="permission denied"):
        c.execute(
            text("UPDATE approvals SET binding_hash = repeat('0', 64) WHERE id = :i"), {"i": aid}
        )


def test_unknown_approval_id_denied(gw: Gateway) -> None:
    assert gw.execute_approved("00000000-0000-0000-0000-000000000000").code == "denied"
    assert gw.execute_approved("not-a-uuid").code == "denied"


def test_execution_is_audited(gw: Gateway, gw_operator: Engine, gw_app: Engine) -> None:
    _, aid = park_posting(gw)
    PgApprovalStore(gw_operator).decide(aid, approve=True, by="human-reviewer")
    gw.execute_approved(aid)
    with gw_app.connect() as c:
        rows = c.execute(
            text(
                "SELECT stage, rule, outcome FROM audit_events WHERE approval_id = :i ORDER BY seq"
            ),
            {"i": aid},
        ).all()
    assert [(r.stage, r.outcome) for r in rows][-2:] == [("intent", None), ("outcome", "success")]
