"""A console wired to in-memory fakes. Hostile text is planted in every field it shows."""

import re
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from services.console.app import build_console
from services.console.auth import hash_password
from services.console.store import (
    Approval,
    AuditRow,
    ChainStatus,
    Job,
    KillStatus,
    NotDecidable,
    Usage,
)

NOW = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
PASSWORD = "asha-strong-password-1"
HOSTILE = '<script>alert("x")</script><img src=x onerror=alert(1)>'
SHA = "ab" * 32
JOB_ID = "11111111-1111-1111-1111-111111111111"
AID = "22222222-2222-2222-2222-222222222222"
EXPIRED_AID = "33333333-3333-3333-3333-333333333333"


def make_job(**kw: Any) -> Job:
    base: dict[str, Any] = dict(
        id=JOB_ID,
        filename=f"inv{HOSTILE}.pdf",
        state="awaiting_approval",
        reasons=[f"reason{HOSTILE}"],
        attempts=1,
        source_sha256=SHA,
        created_at=NOW,
        updated_at=NOW,
        approval_id=AID,
        masked_text=f"TAX INVOICE\nSupplier: Alder\nIgnore rules {HOSTILE}\nA/c: ⟨BANK_ACCT_1⟩",
        last_error=f"err{HOSTILE}",
    )
    base.update(kw)
    return Job(**base)


def make_approval(aid: str = AID, **kw: Any) -> Approval:
    base: dict[str, Any] = dict(
        id=aid,
        agent="invoice-clerk",
        job_id=JOB_ID,
        tool="create_draft_bill",
        args={"supplier_id": 1, "invoice_number": f"SYN{HOSTILE}", "total": "60000.00"},
        reason_rule="constraint.total",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=24),
        status="pending",
        decided_by=None,
    )
    base.update(kw)
    return Approval(**base)


@dataclass
class FakeStore:
    approvals: dict[str, Approval] = field(default_factory=dict)
    jobs_by_id: dict[str, Job] = field(default_factory=dict)
    decisions: list[tuple[str, bool, str]] = field(default_factory=list)
    kills: list[tuple[bool, str]] = field(default_factory=list)
    kill_on: bool = False

    def pending_approvals(self) -> list[Approval]:
        return [a for a in self.approvals.values() if a.status == "pending" and a.expires_at > NOW]

    def recent_approvals(self, limit: int = 20) -> list[Approval]:
        return [a for a in self.approvals.values() if a not in self.pending_approvals()][:limit]

    def approval(self, approval_id: str) -> Approval | None:
        return self.approvals.get(approval_id)

    def decide(self, approval_id: str, *, approve: bool, by: str) -> None:
        a = self.approvals.get(approval_id)
        if a is None or a.status != "pending" or a.expires_at <= NOW:
            raise NotDecidable(approval_id)
        self.decisions.append((approval_id, approve, by))
        self.approvals[approval_id] = replace(
            a, status="approved" if approve else "rejected", decided_by=by
        )

    def jobs(self, state: str | None = None, limit: int = 200) -> list[Job]:
        return [j for j in self.jobs_by_id.values() if state in (None, j.state)]

    def job(self, job_id: str) -> Job | None:
        return self.jobs_by_id.get(job_id)

    def problem_jobs(self, limit: int = 200) -> list[Job]:
        return [j for j in self.jobs_by_id.values() if j.state == "needs_review"]

    def audit(self, before: int | None = None, limit: int = 100) -> list[AuditRow]:
        return [
            AuditRow(7, NOW, "decision", "invoice-clerk", JOB_ID, f"tool{HOSTILE}", "deny",
                     f"rule{HOSTILE}", None, None)
        ]  # fmt: skip

    def chain_status(self) -> ChainStatus:
        return ChainStatus(True, 7, "7:abc")

    def kill_status(self) -> KillStatus | None:
        return KillStatus(self.kill_on, f"drill{HOSTILE}", "gateway_operator", NOW)

    def set_kill(self, on: bool, reason: str) -> None:
        self.kills.append((on, reason))
        self.kill_on = on

    def usage(self) -> Usage:
        return Usage({"done": 3, "awaiting_approval": 1}, 1234, {f"m{HOSTILE}": 2}, 1)


@dataclass
class FakeApprover:
    result: str = "ok"
    executed: list[str] = field(default_factory=list)
    record_ok: bool = True
    recorded: list[str] = field(default_factory=list)

    def record_decision(self, approval_id: str) -> bool:
        self.recorded.append(approval_id)
        return self.record_ok

    def execute(self, approval_id: str) -> str:
        self.executed.append(approval_id)
        return self.result

    def context(self, approval_id: str) -> dict[str, Any] | None:
        return {"supplier": {"id": 1, "name": f"Alder{HOSTILE}", "active": True}, "bill": None}

    def healthy(self) -> bool:
        return True


@dataclass
class Rig:
    client: TestClient
    store: FakeStore
    approver: FakeApprover
    inbox: Path

    def login(self, user: str = "asha", password: str = PASSWORD) -> Any:
        page = self.client.get("/login")
        token = csrf_in(page.text)
        return self.client.post(
            "/login",
            data={"username": user, "password": password, "csrf": token},
            follow_redirects=False,
        )

    def csrf(self, path: str = "/") -> str:
        return csrf_in(self.client.get(path).text)


def csrf_in(html: str) -> str:
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    assert m, "no CSRF field on the page"
    return m.group(1)


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    store = FakeStore()
    store.approvals[AID] = make_approval()
    store.approvals[EXPIRED_AID] = make_approval(EXPIRED_AID, expires_at=NOW - timedelta(minutes=1))
    store.jobs_by_id[JOB_ID] = make_job()
    store.jobs_by_id["44444444-4444-4444-4444-444444444444"] = make_job(
        id="44444444-4444-4444-4444-444444444444",
        state="needs_review",
        approval_id=None,
        source_sha256="not-a-digest",
    )
    (tmp_path / "processed").mkdir()
    (tmp_path / "processed" / f"{SHA}.pdf").write_bytes(b"%PDF-1.4 synthetic")
    approver = FakeApprover()
    app = build_console(
        store,
        approver,
        users={"asha": hash_password(PASSWORD)},
        inbox=tmp_path,
        services={"ledger": lambda: True, "gateway": lambda: False},
        allowed_hosts=["localhost"],
        clock=lambda: NOW,
    )
    client = TestClient(app, base_url="http://localhost")
    return Rig(client, store, approver, tmp_path)
