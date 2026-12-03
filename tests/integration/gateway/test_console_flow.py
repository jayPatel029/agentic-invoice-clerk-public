"""M6 end to end with real databases and the real ledger.

browser (TestClient) -> console (PgConsoleStore: gateway_operator + jobs_console)
                     -> gateway-approver API (approver ledger token) -> ledger.
The agent-facing gateway holds no approver token and cannot post (D-064).
"""

import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import DBAPIError

from services.console.app import build_console
from services.console.auth import hash_password
from services.console.store import PgConsoleStore
from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.approver_app import build_approver_app
from services.gateway.identity import AgentRegistry
from services.gateway.pipeline import Gateway
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.results import Denial, Success
from services.gateway.store_pg import PgApprovalStore, PgAuditSink, PgKillSwitch
from tests.integration.conftest import Pg
from tests.integration.jobs.conftest import CONSOLE_PW, jobs_owner, jobs_urls  # noqa: F401
from tests.integration.ledger.conftest import TOKENS
from tests.integration.ledger.helpers import draft_payload

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[3]
AGENT_TOKEN = "gateway-agent-token-for-tests"
API_TOKEN = "approver-api-token-for-integration-tests"
PASSWORD = "console-password-for-tests"
JOB_ID = "55555555-5555-5555-5555-555555555555"


@pytest.fixture
def jobs_console(pg: Pg, jobs_urls: tuple[str, str]) -> Iterator[Engine]:  # noqa: F811
    eng = create_engine(pg.url("jobs_console", CONSOLE_PW, "jobs"))
    yield eng
    eng.dispose()


def _gateway(client: TestClient, engine: Engine, approver_token: str | None) -> Gateway:
    loaded = load_policy(ROOT / "policies" / "invoice-clerk.yaml")
    registry = (
        AgentRegistry.from_tokens({"invoice-clerk": AGENT_TOKEN}, {"invoice-clerk": loaded})
        if approver_token is None
        else AgentRegistry.policies_only({"invoice-clerk": loaded})
    )
    return Gateway(
        agents=registry,
        adapter=LedgerAdapter(
            client, agent_token=TOKENS["agent_limited"], approver_token=approver_token
        ),
        audit=PgAuditSink(engine),
        kill_switch=PgKillSwitch(engine),
        rate_limiter=MemoryRateLimiter(clock=lambda: datetime.now(UTC)),
        approvals=PgApprovalStore(engine),
    )


class InProcessApprover:
    """HttpApprover's contract, served by the real approver app in process."""

    def __init__(self, api: TestClient) -> None:
        self.api = api
        self.auth = {"Authorization": f"Bearer {API_TOKEN}"}

    def execute(self, approval_id: str) -> str:
        return str(
            self.api.post(f"/approvals/{approval_id}/execute", headers=self.auth).json()["result"]
        )

    def record_decision(self, approval_id: str) -> bool:
        r = self.api.post(f"/approvals/{approval_id}/decision", headers=self.auth)
        return bool(r.json()["recorded"])

    def context(self, approval_id: str) -> dict[str, Any] | None:
        r = self.api.get(f"/approvals/{approval_id}/context", headers=self.auth)
        return r.json() if r.status_code == 200 else None

    def healthy(self) -> bool:
        return True


class Stack:
    def __init__(self, agent_gw: Gateway, browser: TestClient, owner_engine: Engine) -> None:
        self.agent_gw = agent_gw
        self.browser = browser
        self.owner_engine = owner_engine

    def park_posting(self) -> tuple[int, str]:
        bill = self.agent_gw.handle(
            token=AGENT_TOKEN, tool="create_draft_bill", args=draft_payload(), job_id=JOB_ID
        )
        assert isinstance(bill, Success)
        bid = bill.data["bill"]["id"]
        r = self.agent_gw.handle(
            token=AGENT_TOKEN, tool="request_bill_posting", args={"bill_id": bid}, job_id=JOB_ID
        )
        assert isinstance(r, Denial) and r.code == "approval_pending" and r.approval_id
        return bid, r.approval_id

    def csrf(self, path: str = "/") -> str:
        m = re.search(r'name="csrf" value="([^"]+)"', self.browser.get(path).text)
        assert m
        return m.group(1)

    def post(self, path: str) -> Any:
        return self.browser.post(path, data={"csrf": self.csrf()})

    def bill_status(self, bill_id: int) -> str:
        with self.owner_engine.connect() as c:
            return str(
                c.execute(
                    text("SELECT status FROM bills WHERE id = :i"), {"i": bill_id}
                ).scalar_one()
            )


@pytest.fixture
def stack(
    client: TestClient,
    gw_app: Engine,
    gw_operator: Engine,
    owner_engine: Engine,
    jobs_owner: Engine,  # noqa: F811
    jobs_console: Engine,
    tmp_path: Path,
) -> Stack:
    with jobs_owner.begin() as c:
        c.execute(text("TRUNCATE job_events, jobs"))
        c.execute(
            text(
                "INSERT INTO jobs (id, source_sha256, filename, size_bytes, state, masked_text) "
                "VALUES (:i, :s, '<script>x</script>.pdf', 10, 'awaiting_approval', :t)"
            ),
            {"i": JOB_ID, "s": "d" * 64, "t": "Supplier: Alder <img src=x onerror=alert(1)>"},
        )
    approver_gw = _gateway(client, gw_app, TOKENS["approver"])
    api = TestClient(
        build_approver_app(
            approver_gw, approver_gw.adapter, api_token=API_TOKEN, health=lambda: True
        )
    )
    console = build_console(
        PgConsoleStore(gw_operator, jobs_console),
        InProcessApprover(api),
        users={"asha": hash_password(PASSWORD)},
        inbox=tmp_path,
        services={},
        allowed_hosts=["localhost"],
    )
    browser = TestClient(console, base_url="http://localhost")
    page = browser.get("/login").text
    token = re.search(r'name="csrf" value="([^"]+)"', page)
    assert token
    r = browser.post(
        "/login", data={"username": "asha", "password": PASSWORD, "csrf": token.group(1)},
        follow_redirects=False,
    )  # fmt: skip
    assert r.status_code == 303
    return Stack(_gateway(client, gw_app, None), browser, owner_engine)


def test_approve_in_the_console_posts_the_bill_once(stack: Stack, gw_operator: Engine) -> None:
    bill_id, aid = stack.park_posting()
    page = stack.browser.get(f"/approvals/{aid}").text
    assert "Alder Synthetic Supplies Ltd" in page  # from the ledger, via gateway-approver
    assert "&lt;img src=x" in page and "<img src=x" not in page  # job text escaped
    r = stack.post(f"/approvals/{aid}/approve")
    assert "Approved and executed" in r.text
    assert stack.bill_status(bill_id) == "posted"
    with gw_operator.connect() as c:
        row = c.execute(
            text("SELECT status, decided_by FROM approvals WHERE id = :i"), {"i": aid}
        ).one()
    assert tuple(row) == ("used", "asha")
    again = stack.post(f"/approvals/{aid}/execute")
    assert "Nothing was posted" in again.text  # single use


def test_reject_in_the_console_leaves_the_draft(stack: Stack) -> None:
    bill_id, aid = stack.park_posting()
    r = stack.post(f"/approvals/{aid}/reject")
    assert "Rejected" in r.text and stack.bill_status(bill_id) == "draft"


def test_bill_changed_after_the_page_was_shown_is_not_posted(stack: Stack) -> None:
    bill_id, aid = stack.park_posting()
    stack.browser.get(f"/approvals/{aid}")
    with stack.owner_engine.begin() as c:
        c.execute(text("UPDATE bills SET subtotal = 2000, tax = 360, total = 2360 WHERE id = :i"),
                  {"i": bill_id})  # fmt: skip
    r = stack.post(f"/approvals/{aid}/approve")
    assert "Nothing was posted" in r.text and stack.bill_status(bill_id) == "draft"


def test_expired_approval_cannot_be_decided(stack: Stack, gw_owner: Engine) -> None:
    bill_id, aid = stack.park_posting()
    with gw_owner.begin() as c:
        c.execute(text("ALTER TABLE approvals DISABLE TRIGGER USER"))
        c.execute(
            text("UPDATE approvals SET created_at = now() - interval '2 minutes', "
                 "expires_at = now() - interval '1 minute' WHERE id = :i"),
            {"i": aid},
        )  # fmt: skip
        c.execute(text("ALTER TABLE approvals ENABLE TRIGGER USER"))
    page = stack.browser.get(f"/approvals/{aid}").text
    assert f"/approvals/{aid}/approve" not in page
    r = stack.post(f"/approvals/{aid}/approve")
    assert r.status_code == 409 and stack.bill_status(bill_id) == "draft"


def test_kill_switch_from_the_console_blocks_approving(stack: Stack, gw_operator: Engine) -> None:
    bill_id, aid = stack.park_posting()
    stack.browser.post(
        "/kill", data={"csrf": stack.csrf("/system"), "action": "on", "reason": "drill"}
    )
    r = stack.post(f"/approvals/{aid}/approve")
    assert r.status_code == 409 and "kill switch is on" in r.text.lower()
    assert stack.bill_status(bill_id) == "draft"
    with gw_operator.connect() as c:  # not even recorded as approved
        status = c.execute(text("SELECT status FROM approvals WHERE id = :i"), {"i": aid}).scalar()
    assert status == "pending"
    stack.browser.post(
        "/kill", data={"csrf": stack.csrf("/system"), "action": "off", "reason": "done"}
    )


def test_agent_facing_gateway_cannot_post_even_with_an_approval(
    stack: Stack, gw_operator: Engine
) -> None:
    bill_id, aid = stack.park_posting()
    PgApprovalStore(gw_operator).decide(aid, approve=True, by="asha")
    r = stack.agent_gw.execute_approved(aid)  # no approver token in this instance
    assert not isinstance(r, Success)
    assert stack.bill_status(bill_id) == "draft"


def test_jobs_console_role_is_read_only(jobs_console: Engine) -> None:
    with jobs_console.connect() as c:
        c.execute(text("SELECT count(*) FROM jobs, job_events"))
    for sql in (
        "UPDATE jobs SET state = 'done'",
        "INSERT INTO jobs (source_sha256, filename, size_bytes) VALUES (repeat('e', 64), 'x', 1)",
        "DELETE FROM jobs",
    ):
        with pytest.raises(DBAPIError), jobs_console.begin() as c:
            c.execute(text(sql))


def test_audit_page_reports_the_chain(stack: Stack) -> None:
    stack.park_posting()
    body = stack.browser.get("/audit").text
    assert "Hash chain OK" in body and "request_bill_posting" in body


def test_both_decisions_are_in_the_audit_chain(stack: Stack, gw_operator: Engine) -> None:
    """D-069. The operator login still cannot write audit events; gateway-approver records them."""
    for action, rule, decision in (
        ("reject", "approval.rejected", "deny"),
        ("approve", "approval.approved", "allow"),
    ):
        bill = stack.agent_gw.handle(
            token=AGENT_TOKEN,
            tool="create_draft_bill",
            args=draft_payload(invoice_number=f"INV-{action}", source_sha256="c" * 64)
            if action == "approve"
            else draft_payload(),
            job_id=JOB_ID,
        )
        assert isinstance(bill, Success), bill
        parked = stack.agent_gw.handle(
            token=AGENT_TOKEN,
            tool="request_bill_posting",
            args={"bill_id": bill.data["bill"]["id"]},
            job_id=JOB_ID,
        )
        assert isinstance(parked, Denial) and parked.approval_id
        stack.post(f"/approvals/{parked.approval_id}/{action}")
        with gw_operator.connect() as c:
            row = c.execute(
                text("SELECT rule, decision, args FROM audit_events "
                     "WHERE approval_id = :i AND rule LIKE 'approval._%ed'"),
                {"i": parked.approval_id},
            ).one()  # fmt: skip
        assert (row.rule, row.decision) == (rule, decision) and '"asha"' in row.args
    assert "Hash chain OK" in stack.browser.get("/audit").text
