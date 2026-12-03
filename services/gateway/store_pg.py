"""Postgres-backed audit sink, kill switch and approval store (gateway database)."""

import json
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from services.gateway.approvals import ApprovalRequest
from services.gateway.audit import AuditEvent, AuditWriteError
from services.gateway.auditchain import GENESIS, canonical_args, canonical_event, chain_hash

# Arbitrary constant: every writer takes this transaction-scoped advisory lock, so
# events are appended one at a time and the chain cannot fork.
AUDIT_LOCK_KEY = 0x4A55_D17


class PgAuditSink:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def has_event(self, approval_id: str, rule: str) -> bool:
        with self.engine.connect() as c:
            return (
                c.execute(
                    text("SELECT 1 FROM audit_events WHERE approval_id = :a AND rule = :r LIMIT 1"),
                    {"a": approval_id, "r": rule},
                ).first()
                is not None
            )

    def append(self, event: AuditEvent) -> None:
        args = canonical_args(event.args)
        try:
            with self.engine.begin() as c:
                c.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": AUDIT_LOCK_KEY})
                last = c.execute(
                    text("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
                ).first()
                seq = (last.seq + 1) if last else 1
                prev = last.hash if last else GENESIS
                fields: dict[str, Any] = dict(
                    seq=seq,
                    time=event.time,
                    stage=event.stage,
                    agent=event.agent,
                    job_id=event.job_id,
                    tool=event.tool,
                    args=args,
                    decision=event.decision,
                    rule=event.rule,
                    policy_hash=event.policy_hash,
                    outcome=event.outcome,
                    approval_id=event.approval_id,
                )
                h = chain_hash(prev, canonical_event(**fields))
                c.execute(
                    text(
                        "INSERT INTO audit_events (seq, time, stage, agent, job_id, tool, args, decision, rule, "
                        "policy_hash, outcome, approval_id, prev_hash, hash) VALUES (:seq, :time, :stage, :agent, "
                        ":job_id, :tool, :args, :decision, :rule, :policy_hash, :outcome, :approval_id, :prev, :h)"
                    ),
                    {**fields, "prev": prev, "h": h},
                )
        except SQLAlchemyError as e:
            raise AuditWriteError(type(e).__name__) from e


class PgKillSwitch:
    """State = the latest row. No rows = off. Releasing requires the operator role (DB trigger)."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def is_on(self) -> bool:
        with self.engine.connect() as c:
            row = c.execute(
                text("SELECT engaged FROM kill_switch_events ORDER BY id DESC LIMIT 1")
            ).first()
        return bool(row.engaged) if row else False

    def status(self) -> dict[str, Any] | None:
        with self.engine.connect() as c:
            row = c.execute(
                text(
                    "SELECT engaged, reason, actor, time FROM kill_switch_events ORDER BY id DESC LIMIT 1"
                )
            ).first()
        return dict(row._mapping) if row else None

    def engage(self, reason: str) -> None:
        self._insert(True, reason)

    def release(self, reason: str) -> None:
        self._insert(False, reason)

    def _insert(self, engaged: bool, reason: str) -> None:
        with self.engine.begin() as c:
            c.execute(
                text("INSERT INTO kill_switch_events (engaged, reason) VALUES (:e, :r)"),
                {"e": engaged, "r": reason[:500]},
            )


@dataclass(frozen=True)
class StoredApproval:
    id: str
    agent: str
    job_id: str
    tool: str
    args: dict[str, Any]
    args_text: str
    record_version: str | None
    binding_hash: str
    reason_rule: str
    created_at: datetime
    expires_at: datetime
    status: str
    decided_by: str | None


class PgApprovalStore:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def create(self, req: ApprovalRequest) -> str:
        approval_id = str(uuid.uuid4())
        with self.engine.begin() as c:
            c.execute(
                text(
                    "INSERT INTO approvals (id, agent, job_id, tool, args, record_version, binding_hash, "
                    "reason_rule, created_at, expires_at) VALUES (:id, :agent, :job, :tool, :args, :rv, :bh, "
                    ":rule, :created, :expires)"
                ),
                {
                    "id": approval_id,
                    "agent": req.agent,
                    "job": req.job_id,
                    "tool": req.tool,
                    "args": canonical_args(req.args),
                    "rv": req.record_version,
                    "bh": req.binding_hash,
                    "rule": req.reason_rule,
                    "created": req.created_at,
                    "expires": req.expires_at,
                },
            )
        return approval_id

    def get(self, approval_id: str) -> StoredApproval | None:
        try:
            uuid.UUID(approval_id)
        except ValueError:
            return None
        with self.engine.connect() as c:
            r = c.execute(text("SELECT * FROM approvals WHERE id = :i"), {"i": approval_id}).first()
        if r is None:
            return None
        try:
            args = json.loads(r.args)
        except ValueError:
            args = {}
        return StoredApproval(
            id=str(r.id),
            agent=r.agent,
            job_id=r.job_id,
            tool=r.tool,
            args=args,
            args_text=r.args,
            record_version=r.record_version,
            binding_hash=r.binding_hash,
            reason_rule=r.reason_rule,
            created_at=r.created_at,
            expires_at=r.expires_at,
            status=r.status,
            decided_by=r.decided_by,
        )

    def list_pending(self) -> list[StoredApproval]:
        with self.engine.connect() as c:
            ids = c.execute(
                text(
                    "SELECT id FROM approvals WHERE status = 'pending' AND expires_at > now() ORDER BY created_at"
                )
            ).scalars()
            id_list = [str(i) for i in ids]
        return [a for a in (self.get(i) for i in id_list) if a is not None]

    def decide(self, approval_id: str, *, approve: bool, by: str) -> None:
        """Operator only (enforced by the database trigger)."""
        with self.engine.begin() as c:
            res = c.execute(
                text(
                    "UPDATE approvals SET status = :s, decided_by = :by WHERE id = :i AND status = 'pending'"
                ),
                {"s": "approved" if approve else "rejected", "by": by, "i": approval_id},
            )
            if res.rowcount != 1:
                raise LookupError("approval not found or not pending")

    def consume(self, approval_id: str) -> bool:
        """Atomically mark an approved, unexpired approval as used. False if that is not possible."""
        try:
            with self.engine.begin() as c:
                res = c.execute(
                    text(
                        "UPDATE approvals SET status = 'used' "
                        "WHERE id = :i AND status = 'approved' AND expires_at > now()"
                    ),
                    {"i": approval_id},
                )
                return res.rowcount == 1
        except SQLAlchemyError:
            return False
