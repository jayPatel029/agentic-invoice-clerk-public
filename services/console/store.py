"""What the console reads and writes, and through which login.

gateway DB as gateway_operator: approvals (read; decide pending ones), audit (read),
                                kill switch (engage / release).
jobs DB as jobs_console:        jobs and job events (SELECT only, D-066).
Nothing here touches the ledger or the vault.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from services.gateway.auditchain import verify
from services.gateway.store_pg import PgApprovalStore, PgKillSwitch, StoredApproval

PROBLEM_STATES = ("needs_review", "quarantined", "failed")


@dataclass(frozen=True)
class Approval:
    id: str
    agent: str
    job_id: str
    tool: str
    args: dict[str, Any]
    reason_rule: str
    created_at: datetime
    expires_at: datetime
    status: str
    decided_by: str | None


@dataclass(frozen=True)
class Job:
    id: str
    filename: str
    state: str
    reasons: list[str]
    attempts: int
    source_sha256: str
    created_at: datetime
    updated_at: datetime
    bill_id: int | None = None
    approval_id: str | None = None
    masked_text: str | None = None
    last_error: str | None = None
    result: dict[str, Any] | None = None


@dataclass(frozen=True)
class AuditRow:
    seq: int
    time: datetime
    stage: str
    agent: str | None
    job_id: str | None
    tool: str
    decision: str
    rule: str
    outcome: str | None
    approval_id: str | None


@dataclass(frozen=True)
class ChainStatus:
    ok: bool
    checked: int
    detail: str


@dataclass(frozen=True)
class KillStatus:
    engaged: bool
    reason: str
    actor: str
    time: datetime


@dataclass(frozen=True)
class Usage:
    jobs_by_state: dict[str, int] = field(default_factory=dict)
    tokens_today: int = 0
    calls_by_model: dict[str, int] = field(default_factory=dict)
    approvals_pending: int = 0


class NotDecidable(Exception):
    """Not pending any more, expired, or unknown."""


class ConsoleStore(Protocol):
    def pending_approvals(self) -> list[Approval]: ...
    def recent_approvals(self, limit: int = 20) -> list[Approval]: ...
    def approval(self, approval_id: str) -> Approval | None: ...
    def decide(self, approval_id: str, *, approve: bool, by: str) -> None: ...
    def jobs(self, state: str | None = None, limit: int = 200) -> list[Job]: ...
    def job(self, job_id: str) -> Job | None: ...
    def problem_jobs(self, limit: int = 200) -> list[Job]: ...
    def audit(self, before: int | None = None, limit: int = 100) -> list[AuditRow]: ...
    def chain_status(self) -> ChainStatus: ...
    def kill_status(self) -> KillStatus | None: ...
    def set_kill(self, on: bool, reason: str) -> None: ...
    def usage(self) -> Usage: ...


def _approval(a: StoredApproval) -> Approval:
    return Approval(
        id=a.id,
        agent=a.agent,
        job_id=a.job_id,
        tool=a.tool,
        args=a.args,
        reason_rule=a.reason_rule,
        created_at=a.created_at,
        expires_at=a.expires_at,
        status=a.status,
        decided_by=a.decided_by,
    )


_JOB_COLS = (
    "id::text, filename, state, reasons, attempts, source_sha256, created_at, updated_at, "
    "bill_id, approval_id, masked_text, last_error, result"
)


def _job(r: Any) -> Job:
    result = r.result if isinstance(r.result, dict) else None
    return Job(
        id=r.id,
        filename=r.filename,
        state=r.state,
        reasons=list(r.reasons or []),
        attempts=r.attempts,
        source_sha256=r.source_sha256,
        created_at=r.created_at,
        updated_at=r.updated_at,
        bill_id=r.bill_id,
        approval_id=r.approval_id,
        masked_text=r.masked_text,
        last_error=r.last_error,
        result=result,
    )


class PgConsoleStore:
    def __init__(self, gateway_operator: Engine, jobs_console: Engine) -> None:
        self.gw = gateway_operator
        self.jobs_db = jobs_console
        self._approvals = PgApprovalStore(gateway_operator)
        self._kill = PgKillSwitch(gateway_operator)

    # ---------------------------------------------------------------- approvals
    def pending_approvals(self) -> list[Approval]:
        return [_approval(a) for a in self._approvals.list_pending()]

    def recent_approvals(self, limit: int = 20) -> list[Approval]:
        with self.gw.connect() as c:
            ids = c.execute(
                text(
                    "SELECT id::text FROM approvals WHERE status <> 'pending' OR expires_at <= now() "
                    "ORDER BY created_at DESC LIMIT :n"
                ),
                {"n": limit},
            ).scalars()
            id_list = list(ids)
        return [_approval(a) for a in (self._approvals.get(i) for i in id_list) if a is not None]

    def approval(self, approval_id: str) -> Approval | None:
        a = self._approvals.get(approval_id)
        return _approval(a) if a else None

    def decide(self, approval_id: str, *, approve: bool, by: str) -> None:
        if self._approvals.get(approval_id) is None:
            raise NotDecidable(approval_id)
        try:  # the database trigger refuses expired or already-decided approvals
            self._approvals.decide(approval_id, approve=approve, by=by)
        except (LookupError, DBAPIError) as e:
            raise NotDecidable(approval_id) from e

    # ---------------------------------------------------------------- jobs
    def jobs(self, state: str | None = None, limit: int = 200) -> list[Job]:
        where = "WHERE state = :s" if state else ""
        with self.jobs_db.connect() as c:
            rows = c.execute(
                text(f"SELECT {_JOB_COLS} FROM jobs {where} ORDER BY created_at DESC LIMIT :n"),  # noqa: S608  # fixed text
                {"s": state, "n": limit},
            ).all()
        return [_job(r) for r in rows]

    def job(self, job_id: str) -> Job | None:
        with self.jobs_db.connect() as c:
            r = c.execute(
                text(f"SELECT {_JOB_COLS} FROM jobs WHERE id::text = :i"),  # noqa: S608  # fixed text
                {"i": job_id[:64]},
            ).first()
        return _job(r) if r else None

    def problem_jobs(self, limit: int = 200) -> list[Job]:
        with self.jobs_db.connect() as c:
            rows = c.execute(
                text(
                    f"SELECT {_JOB_COLS} FROM jobs WHERE state = ANY(:s) "  # noqa: S608  # fixed text
                    "ORDER BY updated_at DESC LIMIT :n"
                ),
                {"s": list(PROBLEM_STATES), "n": limit},
            ).all()
        return [_job(r) for r in rows]

    # ---------------------------------------------------------------- audit
    def audit(self, before: int | None = None, limit: int = 100) -> list[AuditRow]:
        with self.gw.connect() as c:
            rows = c.execute(
                text(
                    "SELECT seq, time, stage, agent, job_id, tool, decision, rule, outcome, approval_id "
                    "FROM audit_events WHERE (CAST(:b AS bigint) IS NULL OR seq < :b) "
                    "ORDER BY seq DESC LIMIT :n"
                ),
                {"b": before, "n": limit},
            ).all()
        return [AuditRow(*r) for r in rows]

    def chain_status(self) -> ChainStatus:
        report = verify(self.gw)
        if report.ok:
            return ChainStatus(True, report.checked, str(report.anchor))
        return ChainStatus(False, report.checked, f"broken at seq {report.first_bad_seq}")

    # ---------------------------------------------------------------- kill switch
    def kill_status(self) -> KillStatus | None:
        st = self._kill.status()
        if not st:
            return None
        return KillStatus(bool(st["engaged"]), str(st["reason"]), str(st["actor"]), st["time"])

    def set_kill(self, on: bool, reason: str) -> None:
        if on:
            self._kill.engage(reason)
        else:
            self._kill.release(reason)

    # ---------------------------------------------------------------- usage
    def usage(self) -> Usage:
        with self.jobs_db.connect() as c:
            by_state = {
                str(r[0]): int(r[1])
                for r in c.execute(text("SELECT state, count(*) FROM jobs GROUP BY state")).all()
            }
            tokens = c.execute(
                text(
                    "SELECT coalesce(sum((result->'usage'->>'input_tokens')::bigint "
                    "+ (result->'usage'->>'output_tokens')::bigint), 0) FROM jobs "
                    "WHERE updated_at >= date_trunc('day', now()) AND result ? 'usage'"
                )
            ).scalar_one()
            calls = c.execute(
                text(
                    "SELECT m->>'model', count(*) FROM jobs, "
                    "jsonb_array_elements(coalesce(result->'model_calls', '[]'::jsonb)) m "
                    "WHERE updated_at >= date_trunc('day', now()) GROUP BY 1 ORDER BY 2 DESC"
                )
            ).all()
        return Usage(
            jobs_by_state=by_state,
            tokens_today=int(tokens),
            calls_by_model={str(k): int(v) for k, v in calls},
            approvals_pending=len(self._approvals.list_pending()),
        )


def args_json(args: dict[str, Any]) -> str:
    return json.dumps(args, indent=2, sort_keys=True, ensure_ascii=False)
