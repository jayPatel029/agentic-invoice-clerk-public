"""Pipeline order and fail-closed behaviour (plan section 8, steps 1-10)."""

from typing import Any

import pytest

from services.gateway.audit import AuditWriteError
from services.gateway.results import Denial, Success
from tests.unit.gateway.conftest import Rig, draft

# --- step 1: authentication --------------------------------------------------


@pytest.mark.parametrize("token", [None, "", "wrong-token", "agent-token-for-tests-000"])
def test_bad_token_denied_before_anything_else(rig: Rig, token: str | None) -> None:
    r = rig.call("search_supplier", {"query": "a"}, token=token)
    assert isinstance(r, Denial) and r.code == "denied"
    assert rig.adapter.calls == []
    ev = rig.audit.events[-1]
    assert ev.agent is None and ev.rule == "auth.invalid_token"
    assert "wrong-token" not in repr(rig.audit.events)  # tokens never reach the audit log


@pytest.mark.parametrize("field", ["agent", "policy", "role", "token"])
def test_agent_cannot_choose_identity_or_policy_via_args(rig: Rig, field: str) -> None:
    r = rig.call("search_supplier", {"query": "a", field: "finance_admin"})
    assert isinstance(r, Denial) and r.code == "invalid_arguments"


# --- step 2: kill switch -----------------------------------------------------


def test_kill_switch_refuses_every_call(rig: Rig) -> None:
    rig.kill.set(True, reason="test")
    for tool, args in [
        ("search_supplier", {"query": "a"}),
        ("create_draft_bill", draft()),
        ("make_payment", {}),
    ]:
        r = rig.call(tool, args)
        assert isinstance(r, Denial) and r.code == "halted"
    assert rig.adapter.calls == []


def test_kill_switch_error_fails_closed(rig: Rig) -> None:
    def broken() -> bool:
        raise RuntimeError("db down")

    rig.kill.is_on = broken  # type: ignore[method-assign]
    r = rig.call("search_supplier", {"query": "a"})
    assert isinstance(r, Denial) and r.code == "halted"


def test_kill_switch_checked_before_tool_lookup(rig: Rig) -> None:
    rig.kill.set(True, reason="test")
    assert rig.call("no_such_tool").code == "halted"


# --- step 4: strict argument schema ------------------------------------------


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("search_supplier", {}),
        ("search_supplier", {"query": ""}),
        ("search_supplier", {"query": "x" * 101}),
        ("search_supplier", {"query": ["a"]}),
        ("find_purchase_order", {"supplier_id": "1; DROP TABLE"}),
        ("create_draft_bill", draft(total="12.345")),  # 3 decimals
        ("create_draft_bill", draft(total=1210.0)),  # float, not a decimal string
        ("create_draft_bill", draft(lines=[])),
        ("request_bill_posting", {"bill_id": True}),
    ],
)
def test_invalid_arguments_rejected(rig: Rig, tool: str, args: dict[str, Any]) -> None:
    r = rig.call(tool, args)
    assert isinstance(r, Denial) and r.code == "invalid_arguments"
    assert rig.adapter.calls == []


def test_invalid_arguments_report_fields_not_values(rig: Rig) -> None:
    r = rig.call("search_supplier", {"query": "a", "evil": "<script>"})
    assert isinstance(r, Denial)
    assert r.fields == ["evil"]
    assert "<script>" not in repr(r)


# --- step 5: rate limit and job budget ---------------------------------------


def test_job_budget(rig: Rig) -> None:
    results = [rig.call("search_supplier", {"query": "a"}, job_id="job-x") for _ in range(16)]
    assert all(isinstance(r, Success) for r in results[:15])
    assert isinstance(results[15], Denial) and results[15].code == "rate_limited"
    assert isinstance(rig.call("search_supplier", {"query": "a"}, job_id="job-y"), Success)


# --- step 7: intent audit must succeed before execution -----------------------


def test_intent_audit_failure_blocks_execution(rig: Rig) -> None:
    def fail(_event: object) -> None:
        raise AuditWriteError("disk full")

    rig.audit.append = fail  # type: ignore[method-assign,assignment]
    r = rig.call("create_draft_bill", draft())
    assert isinstance(r, Denial) and r.code == "denied"
    assert rig.adapter.calls == []


def test_intent_then_outcome_events_for_allowed_call(rig: Rig) -> None:
    rig.call("search_supplier", {"query": "alder"})
    stages = [(e.stage, e.decision) for e in rig.audit.events]
    assert stages == [("intent", "allow"), ("outcome", "allow")]
    intent, outcome = rig.audit.events
    assert intent.policy_hash is not None
    assert intent.policy_hash == outcome.policy_hash and len(intent.policy_hash) == 64
    assert intent.rule == "tools.search_supplier.allow"
    assert outcome.outcome == "success"


def test_approval_writes_intent_and_no_execution(rig: Rig) -> None:
    rig.call("request_bill_posting", {"bill_id": 1})
    # bill 1 does not exist in a fresh fake: tool error, no approval, still audited
    assert rig.audit.events[-1].outcome == "bill_not_found"


# --- step 9: backend failures -------------------------------------------------


def test_backend_exception_is_contained(rig: Rig) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise ConnectionError("ledger down")

    rig.adapter.search_suppliers = boom  # type: ignore[method-assign,assignment]
    r = rig.call("search_supplier", {"query": "a"})
    assert r.code == "backend_unavailable"
    assert rig.audit.events[-1].outcome == "backend_unavailable"


# --- unexpected internal errors fail closed ----------------------------------


def test_unexpected_error_fails_closed(rig: Rig) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise ZeroDivisionError

    rig.gateway._evaluate = boom  # type: ignore[method-assign,assignment]
    r = rig.call("search_supplier", {"query": "a"})
    assert isinstance(r, Denial) and r.code == "denied"
    assert rig.adapter.calls == []
