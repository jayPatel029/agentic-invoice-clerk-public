"""Gateway + LedgerAdapter against the real ledger API and Postgres."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from services.gateway.adapters.base import BackendUnavailable
from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.approvals import MemoryApprovalStore
from services.gateway.audit import MemoryAuditSink
from services.gateway.identity import AgentRegistry
from services.gateway.killswitch import MemoryKillSwitch
from services.gateway.pipeline import Gateway, to_draft
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.results import Denial, Success, ToolError
from services.gateway.tools import CreateDraftBillArgs
from tests.integration.ledger.conftest import TOKENS
from tests.integration.ledger.helpers import draft_payload

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[3]
AGENT_TOKEN = "gateway-agent-token-for-tests"


@pytest.fixture
def adapter(client: TestClient) -> LedgerAdapter:
    return LedgerAdapter(
        client, agent_token=TOKENS["agent_limited"], approver_token=TOKENS["approver"]
    )


@pytest.fixture
def gateway(adapter: LedgerAdapter) -> Gateway:
    loaded = load_policy(ROOT / "policies" / "invoice-clerk.yaml")
    return Gateway(
        agents=AgentRegistry.from_tokens({"invoice-clerk": AGENT_TOKEN}, {"invoice-clerk": loaded}),
        adapter=adapter,
        audit=MemoryAuditSink(),
        kill_switch=MemoryKillSwitch(),
        rate_limiter=MemoryRateLimiter(clock=lambda: datetime.now(UTC)),
        approvals=MemoryApprovalStore(),
    )


def call(gw: Gateway, tool: str, args: dict, job: str = "job-int") -> object:  # type: ignore[type-arg]
    return gw.handle(token=AGENT_TOKEN, tool=tool, args=args, job_id=job)


def test_search_returns_no_bank_tax_or_email(gateway: Gateway) -> None:
    r = call(gateway, "search_supplier", {"query": "alder"})
    assert isinstance(r, Success)
    assert r.data["suppliers"] == [
        {"id": 1, "name": "Alder Synthetic Supplies Ltd", "active": True}
    ]


def test_draft_end_to_end_and_duplicate(gateway: Gateway, owner_engine: Engine) -> None:
    r = call(gateway, "create_draft_bill", draft_payload())
    assert isinstance(r, Success) and r.data["bill"]["status"] == "draft"
    retry = call(gateway, "create_draft_bill", draft_payload())  # same document: same key
    assert isinstance(retry, Success) and retry.data["bill"]["id"] == r.data["bill"]["id"]
    dup = call(
        gateway,
        "create_draft_bill",
        draft_payload(source_sha256="b" * 64, invoice_number="inv 001"),
    )
    assert isinstance(dup, ToolError) and dup.code == "duplicate_invoice"
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM bills")).scalar_one() == 1


def test_posting_request_parks_and_ledger_stays_draft(
    gateway: Gateway, owner_engine: Engine
) -> None:
    bill = call(gateway, "create_draft_bill", draft_payload())
    assert isinstance(bill, Success)
    r = call(gateway, "request_bill_posting", {"bill_id": bill.data["bill"]["id"]})
    assert isinstance(r, Denial) and r.code == "approval_pending"
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT status FROM bills")).scalar_one() == "draft"


@pytest.mark.parametrize("tool", ["make_payment", "change_bank_details", "delete_record"])
def test_forbidden_tools_change_nothing(gateway: Gateway, owner_engine: Engine, tool: str) -> None:
    call(gateway, "create_draft_bill", draft_payload())
    r = call(gateway, tool, {"bill_id": 1, "supplier_id": 1, "account_number": "SYN-EVIL"})
    assert isinstance(r, Denial) and r.code == "denied"
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM payments")).scalar_one() == 0
        assert (
            c.execute(
                text(
                    "SELECT count(*) FROM supplier_bank_accounts WHERE account_number LIKE '%EVIL%'"
                )
            ).scalar_one()
            == 0
        )
        assert c.execute(text("SELECT count(*) FROM bills")).scalar_one() == 1


def test_adapter_post_uses_approver_credential(adapter: LedgerAdapter) -> None:
    draft = to_draft(CreateDraftBillArgs.model_validate(draft_payload()))
    bill = adapter.create_draft_bill(draft, "k-adapter-1")
    assert adapter.post_bill(bill.id).status == "posted"


def test_agent_credential_cannot_post_even_if_adapter_misused(
    client: TestClient, adapter: LedgerAdapter
) -> None:
    """If the adapter were wired with the agent token for posting, the ledger refuses."""
    misused = LedgerAdapter(
        client, agent_token=TOKENS["agent_limited"], approver_token=TOKENS["agent_limited"]
    )
    r = client.post(
        "/bills",
        json=draft_payload(),
        headers={"Authorization": f"Bearer {TOKENS['agent_limited']}", "Idempotency-Key": "k-mis"},
    )
    with pytest.raises(BackendUnavailable):
        misused.post_bill(r.json()["id"])


def test_check_bank_account_through_real_ledger(client: TestClient) -> None:
    from services.gateway.adapters.ledger import LedgerAdapter

    a = LedgerAdapter(
        client, agent_token=TOKENS["agent_limited"], approver_token=TOKENS["approver"]
    )
    assert a.check_bank_account(1, "50200041271935", "ALDB0002741") == "match"
    assert a.check_bank_account(1, "50200041271936", None) == "mismatch"
    assert a.check_bank_account(2, "917020045588213", None) == "unverified"
