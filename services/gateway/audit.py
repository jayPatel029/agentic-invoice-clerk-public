"""Audit events. Part A: the event shape and an in-memory sink.

Part B adds the Postgres sink: append-only role, advisory lock, hash chain.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, Protocol

Stage = Literal["decision", "intent", "outcome"]


class AuditWriteError(Exception):
    pass


@dataclass(frozen=True)
class AuditEvent:
    time: datetime
    # decision = refused before execution, or a human decided an approval (D-069);
    # intent/outcome bracket an execution
    stage: Stage
    agent: str | None  # None when authentication failed
    job_id: str | None
    tool: str
    args: Any  # as received (already masked text); size-capped
    decision: Literal["allow", "require_approval", "deny"]
    rule: str
    policy_hash: str | None  # None only when no agent (and so no policy) was identified
    outcome: str | None = None
    approval_id: str | None = None


class AuditSink(Protocol):
    def append(self, event: AuditEvent) -> None:
        """Persist the event or raise AuditWriteError."""

    def has_event(self, approval_id: str, rule: str) -> bool:
        """True if this approval already has an event with this rule."""
        ...


class MemoryAuditSink:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def append(self, event: AuditEvent) -> None:
        self.events.append(event)

    def has_event(self, approval_id: str, rule: str) -> bool:
        return any(e.approval_id == approval_id and e.rule == rule for e in self.events)
