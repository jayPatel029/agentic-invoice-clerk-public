"""gateway-approver (D-064): the only holder of the ledger approver token.

Its API runs an approved action through `Gateway.execute_approved` (which re-checks
everything and consumes the approval once) and shows the record an approver decides on.
"""

from typing import Any

import pytest
from starlette.testclient import TestClient

from services.gateway.approver_app import build_approver_app
from services.gateway.identity import AgentRegistry
from services.gateway.policy import load_policy
from tests.unit.gateway.conftest import POLICY, Rig, draft

API_TOKEN = "approver-api-token-for-tests-0001"


@pytest.fixture
def api(rig: Rig) -> TestClient:
    app = build_approver_app(rig.gateway, rig.adapter, api_token=API_TOKEN, health=lambda: True)
    return TestClient(app)


def auth(token: str = API_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def park_posting(rig: Rig) -> tuple[int, str]:
    bill = rig.call("create_draft_bill", draft())
    bill_id = bill.data["bill"]["id"]
    r = rig.call("request_bill_posting", {"bill_id": bill_id})
    assert r.code == "approval_pending"
    return bill_id, str(r.approval_id)


@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/approvals/x/execute"), ("GET", "/approvals/x/context")],
)
@pytest.mark.parametrize("token", [None, "wrong-token", API_TOKEN + "x", ""])
def test_every_operator_route_needs_the_token(
    api: TestClient, method: str, path: str, token: str | None
) -> None:
    headers = {} if token is None else auth(token)
    r = api.request(method, path, headers=headers)
    assert r.status_code == 401
    assert "approval" not in r.text.lower()


def test_health_is_open_and_says_nothing(api: TestClient) -> None:
    r = api.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_execute_posts_an_approved_bill_once(api: TestClient, rig: Rig) -> None:
    bill_id, aid = park_posting(rig)
    rig.approvals.decide(aid, approve=True, by="asha")
    r = api.post(f"/approvals/{aid}/execute", headers=auth())
    assert r.status_code == 200 and r.json()["result"] == "ok"
    assert rig.adapter.bills[bill_id].status == "posted"
    again = api.post(f"/approvals/{aid}/execute", headers=auth())
    assert again.json()["result"] == "denied"  # single use


def test_execute_refuses_a_pending_or_rejected_approval(api: TestClient, rig: Rig) -> None:
    bill_id, aid = park_posting(rig)
    assert api.post(f"/approvals/{aid}/execute", headers=auth()).json()["result"] == "denied"
    rig.approvals.decide(aid, approve=False, by="asha")
    assert api.post(f"/approvals/{aid}/execute", headers=auth()).json()["result"] == "denied"
    assert rig.adapter.bills[bill_id].status == "draft"


def test_execute_refuses_when_the_bill_changed_after_approval(api: TestClient, rig: Rig) -> None:
    bill_id, aid = park_posting(rig)
    rig.approvals.decide(aid, approve=True, by="asha")
    b = rig.adapter.bills[bill_id]
    rig.adapter.bills[bill_id] = type(b)(**{**b.__dict__, "total": b.total + 1})
    assert api.post(f"/approvals/{aid}/execute", headers=auth()).json()["result"] == "denied"


def test_execute_refuses_while_the_kill_switch_is_on(api: TestClient, rig: Rig) -> None:
    _, aid = park_posting(rig)
    rig.approvals.decide(aid, approve=True, by="asha")
    rig.kill.engage("drill")
    assert api.post(f"/approvals/{aid}/execute", headers=auth()).json()["result"] == "halted"


def test_context_shows_the_bill_and_supplier_for_a_posting(api: TestClient, rig: Rig) -> None:
    bill_id, aid = park_posting(rig)
    r = api.get(f"/approvals/{aid}/context", headers=auth())
    body: dict[str, Any] = r.json()
    assert body["bill"]["id"] == bill_id and body["bill"]["total"] == "1180.00"
    assert body["supplier"]["name"] == "Alder Synthetic Supplies Ltd"
    assert "account" not in str(body).lower()  # no bank data in the console


def test_context_for_an_over_threshold_draft_shows_the_supplier(api: TestClient, rig: Rig) -> None:
    big = {"description": "Big", "quantity": "1", "unit_price": "60000.00", "amount": "60000.00"}
    r = rig.call(
        "create_draft_bill", draft(subtotal="60000.00", tax="0.00", total="60000.00", lines=[big])
    )
    assert r.code == "approval_pending"
    body = api.get(f"/approvals/{r.approval_id}/context", headers=auth()).json()
    assert body["supplier"]["id"] == 1 and body["bill"] is None


def test_context_of_an_unknown_approval_is_404(api: TestClient) -> None:
    r = api.get("/approvals/00000000-0000-0000-0000-000000000000/context", headers=auth())
    assert r.status_code == 404


def test_policy_only_registry_never_authenticates_anyone() -> None:
    reg = AgentRegistry.policies_only({"invoice-clerk": load_policy(POLICY)})
    assert reg.by_name("invoice-clerk") is not None
    for token in ("", "policy-only:invoice-clerk", "invoice-clerk", "x" * 64):
        assert reg.authenticate(token) is None


def test_agent_facing_gateway_refuses_the_approver_token(monkeypatch: pytest.MonkeyPatch) -> None:
    from services.gateway import app

    monkeypatch.setenv("LEDGER_TOKEN_APPROVER", "x" * 40)
    monkeypatch.delenv("LEDGER_TOKEN_FINANCE", raising=False)
    with pytest.raises(RuntimeError, match="gateway-approver"):
        app.create_app()


def test_short_api_token_is_refused(rig: Rig) -> None:
    with pytest.raises(RuntimeError, match="APPROVER_API_TOKEN"):
        build_approver_app(rig.gateway, rig.adapter, api_token="short", health=lambda: True)


def test_kill_switch_refusal_is_audited_with_the_approval_id(api: TestClient, rig: Rig) -> None:
    _, aid = park_posting(rig)
    rig.approvals.decide(aid, approve=True, by="asha")
    rig.kill.engage("drill")
    api.post(f"/approvals/{aid}/execute", headers=auth())
    refusal = rig.audit.events[-1]
    assert refusal.rule == "kill_switch" and refusal.approval_id == aid


# ---------------------------------------------------------------- D-069: decisions are audited


def decisions(rig: Rig, aid: str) -> list[Any]:
    return [
        e
        for e in rig.audit.events
        if e.approval_id == aid and e.rule in ("approval.approved", "approval.rejected")
    ]


def test_execute_audits_the_approval_before_running_it(api: TestClient, rig: Rig) -> None:
    _, aid = park_posting(rig)
    rig.approvals.decide(aid, approve=True, by="asha")
    api.post(f"/approvals/{aid}/execute", headers=auth())
    rules = [(e.stage, e.rule) for e in rig.audit.events if e.approval_id == aid][-3:]
    assert rules == [
        ("decision", "approval.approved"),
        ("intent", "approval.execute"),
        ("outcome", "approval.execute"),
    ]
    (event,) = decisions(rig, aid)
    assert event.decision == "allow" and event.args["decided_by"] == "asha"


def test_rejection_is_audited(api: TestClient, rig: Rig) -> None:
    _, aid = park_posting(rig)
    rig.approvals.decide(aid, approve=False, by="asha")
    r = api.post(f"/approvals/{aid}/decision", headers=auth())
    assert r.status_code == 200 and r.json() == {"recorded": True}
    (event,) = decisions(rig, aid)
    assert (event.rule, event.decision) == ("approval.rejected", "deny")
    assert event.args["decided_by"] == "asha"


def test_decision_is_recorded_once_even_if_execution_is_retried(api: TestClient, rig: Rig) -> None:
    _, aid = park_posting(rig)
    rig.approvals.decide(aid, approve=True, by="asha")
    rig.kill.engage("drill")
    for _ in range(3):
        api.post(f"/approvals/{aid}/execute", headers=auth())
    assert len(decisions(rig, aid)) == 1


def test_pending_approval_records_no_decision(api: TestClient, rig: Rig) -> None:
    _, aid = park_posting(rig)
    r = api.post(f"/approvals/{aid}/decision", headers=auth())
    assert r.json() == {"recorded": False} and decisions(rig, aid) == []


def test_nothing_runs_if_the_decision_cannot_be_audited(
    api: TestClient, rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    bill_id, aid = park_posting(rig)
    rig.approvals.decide(aid, approve=True, by="asha")

    def broken(_: Any) -> None:
        raise RuntimeError("audit down")

    monkeypatch.setattr(rig.audit, "append", broken)
    r = api.post(f"/approvals/{aid}/execute", headers=auth())
    assert r.json()["result"] == "audit_unavailable"
    assert rig.adapter.bills[bill_id].status == "draft"
    assert rig.approvals.get(aid).status == "approved"  # type: ignore[union-attr]  # not consumed


def test_decision_route_needs_the_token(api: TestClient) -> None:
    assert api.post("/approvals/x/decision").status_code == 401
