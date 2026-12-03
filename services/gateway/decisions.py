"""Pure policy decisions. No I/O. Deny unless the policy explicitly says otherwise."""

from dataclasses import dataclass
from decimal import Decimal
from typing import Literal

from services.gateway.policy import Policy, ToolPolicy
from services.gateway.tools import TOOLS, Args

Effect = Literal["allow", "require_approval", "deny"]


@dataclass(frozen=True)
class Decision:
    effect: Effect
    rule: str  # which rule produced it; recorded in the audit log, never shown to the agent


def tool_gate(policy: Policy, tool: str) -> Decision:
    """Step 3. Exact-match lookup; anything not listed, or listed as forbid, is denied."""
    tp = policy.tools.get(tool)
    if tp is None:
        return Decision("deny", "default_deny")
    if tp.effect == "forbid":
        return Decision("deny", f"tools.{tool}.forbid")
    if tool not in TOOLS:  # unreachable for a validated policy; kept as a second check
        return Decision("deny", "not_implemented")
    return Decision("allow", f"tools.{tool}.{tp.effect}")


def check_constraints(tool: str, tp: ToolPolicy, args: Args) -> Decision:
    """Step 6 (pure part). Effect from the policy, then each constraint in file order."""
    if tp.effect == "require_approval":
        return Decision("require_approval", f"tools.{tool}.require_approval")
    if tp.effect != "allow":
        return Decision("deny", f"tools.{tool}.{tp.effect}")
    on_fail: Effect = "require_approval" if tp.on_constraint_fail == "require_approval" else "deny"
    for field, c in tp.constraints.items():
        value = getattr(args, field)
        where = f"tools.{tool}.constraints.{field}"
        if c.lte is not None and not Decimal(value) <= c.lte:
            return Decision(on_fail, f"{where}.lte")
        if c.gte is not None and not Decimal(value) >= c.gte:
            return Decision(on_fail, f"{where}.gte")
        if c.in_ is not None and value not in c.in_:
            return Decision(on_fail, f"{where}.in")
    return Decision("allow", f"tools.{tool}.allow")
