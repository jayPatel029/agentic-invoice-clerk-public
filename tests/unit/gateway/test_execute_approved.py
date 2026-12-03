"""execute_approved with in-memory parts: the gateway's own checks, without the database's."""

from tests.unit.gateway.conftest import Rig, draft


def parked(rig: Rig) -> str:
    bill = rig.call("create_draft_bill", draft())
    r = rig.call("request_bill_posting", {"bill_id": bill.data["bill"]["id"]})
    assert r.approval_id
    return str(r.approval_id)


def test_expiry_checked_by_gateway_itself(rig: Rig) -> None:
    aid = parked(rig)
    rig.approvals.decide(aid, approve=True, by="human")
    rig.clock.advance(1441 * 60)  # policy ttl is 1440 minutes
    assert rig.gateway.execute_approved(aid).code == "denied"
    assert "post_bill" not in rig.adapter.calls
    assert rig.audit.events[-1].rule == "approval.expired"


def test_approved_executes_once(rig: Rig) -> None:
    aid = parked(rig)
    rig.approvals.decide(aid, approve=True, by="human")
    assert rig.gateway.execute_approved(aid).code == "ok"
    assert rig.gateway.execute_approved(aid).code == "denied"
    assert rig.adapter.calls.count("post_bill") == 1


def test_policy_change_revokes_pending_approvals(rig: Rig) -> None:
    """If the policy in force no longer lists the tool, an old approval cannot run."""
    aid = parked(rig)
    rig.approvals.decide(aid, approve=True, by="human")
    agent = rig.gateway.agents.by_name("invoice-clerk")
    assert agent is not None
    tools = dict(agent.policy.policy.tools)
    tools.pop("request_bill_posting")
    object.__setattr__(
        agent.policy, "policy", agent.policy.policy.model_copy(update={"tools": tools})
    )
    assert rig.gateway.execute_approved(aid).code == "denied"
    assert rig.audit.events[-1].rule == "approval.tool_no_longer_allowed"
