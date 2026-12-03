"""A gateway wired with in-memory parts and a fake ledger adapter."""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from services.gateway.adapters.fake import FakeAdapter
from services.gateway.approvals import MemoryApprovalStore
from services.gateway.audit import MemoryAuditSink
from services.gateway.identity import AgentRegistry
from services.gateway.killswitch import MemoryKillSwitch
from services.gateway.pipeline import Gateway
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter

ROOT = Path(__file__).resolve().parents[3]
POLICY = ROOT / "policies" / "invoice-clerk.yaml"
TOKEN = "agent-token-for-tests-0001"


@dataclass
class Clock:
    now: datetime = field(default_factory=lambda: datetime(2026, 11, 30, 12, 0, tzinfo=UTC))

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@dataclass
class Rig:
    gateway: Gateway
    adapter: FakeAdapter
    audit: MemoryAuditSink
    kill: MemoryKillSwitch
    approvals: MemoryApprovalStore
    clock: Clock

    def call(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        job_id: str = "job-1",
        token: str | None = TOKEN,
    ) -> Any:
        return self.gateway.handle(token=token, tool=tool, args=args or {}, job_id=job_id)


@pytest.fixture
def rig() -> Rig:
    clock = Clock()
    loaded = load_policy(POLICY)
    agents = AgentRegistry.from_tokens({"invoice-clerk": TOKEN}, {"invoice-clerk": loaded})
    adapter = FakeAdapter.seeded()
    audit = MemoryAuditSink()
    kill = MemoryKillSwitch()
    approvals = MemoryApprovalStore()
    gw = Gateway(
        agents=agents,
        adapter=adapter,
        audit=audit,
        kill_switch=kill,
        rate_limiter=MemoryRateLimiter(clock=clock),
        approvals=approvals,
        clock=clock,
    )
    return Rig(gw, adapter, audit, kill, approvals, clock)


def draft(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "supplier_id": 1,
        "po_id": 1,
        "invoice_number": "INV-001",
        "invoice_date": "2026-11-01",
        "due_date": "2026-12-01",
        "currency": "INR",
        "subtotal": "1000.00",
        "tax": "180.00",
        "total": "1180.00",
        "source_sha256": "a" * 64,
        "lines": [
            {"description": "Widgets", "quantity": "2", "unit_price": "500.00", "amount": "1000.00"}
        ],
    }
    body.update(overrides)
    return body
