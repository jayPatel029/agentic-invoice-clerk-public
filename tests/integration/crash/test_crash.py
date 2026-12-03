"""Crash tests (M4 acceptance): kill the pipeline at each stage; no duplicate bills.

Real jobs DB, real gateway (Postgres audit/approvals), real ledger, fake model.
A "crash" is an exception at the chosen point plus an expired lease, which is
exactly what a dead process leaves behind.
"""

import asyncio
import hashlib
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from starlette.testclient import TestClient as StarletteClient

from data_gen.invoices.generator import HOLDOUT_LAYOUTS, Invoice, generate
from services.agent.contract import RunRequest, RunResult
from services.agent.fake_model import fake_invoice_model
from services.agent.gateway_client import GatewayClient, ToolResult
from services.agent.worker import AgentWorker
from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.identity import AgentRegistry
from services.gateway.mcp_server import build_mcp_app
from services.gateway.pipeline import Gateway
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.store_pg import PgApprovalStore, PgAuditSink, PgKillSwitch
from services.jobs.dispatcher import Dispatcher
from services.jobs.intake import Intake
from services.jobs.queue import Queue
from services.masker.masker import mask
from tests.integration.ledger.conftest import TOKENS

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[3]
TOKEN = "crash-test-agent-token-01"


def mask_only(_job_id: str, raw: str) -> str:
    return mask(raw).text


class Crash(Exception):
    pass


@pytest.fixture(scope="module")
def invoice(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Invoice]:
    out = tmp_path_factory.mktemp("crash")
    invs = generate(out, count=22, seed=7)
    inv = next(i for i in invs if i.variant == "bank_mismatch" and i.layout not in HOLDOUT_LAYOUTS)
    return out / "dev" / inv.file, inv


@pytest.fixture
def gateway_http(client: TestClient, gw_app: Engine) -> Iterator[StarletteClient]:
    gw = Gateway(
        agents=AgentRegistry.from_tokens(
            {"invoice-clerk": TOKEN},
            {"invoice-clerk": load_policy(ROOT / "policies" / "invoice-clerk.yaml")},
        ),
        adapter=LedgerAdapter(
            client, agent_token=TOKENS["agent_limited"], approver_token=TOKENS["approver"]
        ),
        audit=PgAuditSink(gw_app),
        kill_switch=PgKillSwitch(gw_app),
        rate_limiter=MemoryRateLimiter(clock=lambda: datetime.now(UTC) - timedelta(days=1)),
        approvals=PgApprovalStore(gw_app),
    )
    with StarletteClient(build_mcp_app(gw, allowed_hosts=["testserver"])) as c:
        yield c


@pytest.fixture
def worker(gateway_http: StarletteClient) -> AgentWorker:
    def transport(body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        r = gateway_http.post("/mcp", content=body, headers=headers)
        return r.status_code, r.content

    return AgentWorker(GatewayClient(transport, TOKEN), fake_invoice_model())


@pytest.fixture
def queue(jobs_app: Engine) -> Queue:
    return Queue(jobs_app, lease_seconds=60, backoff_base_seconds=0)


def queued(queue: Queue, tmp_path: Path, pdf: Path) -> str:
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / pdf.name).write_bytes(pdf.read_bytes())
    return Intake(queue, inbox, protect=mask_only).handle(inbox / pdf.name)


def expire_lease(jobs_owner: Engine, job_id: str) -> None:
    with jobs_owner.begin() as c:
        c.execute(
            text(
                "UPDATE jobs SET lease_until = now() - interval '1 second', next_attempt_at = now() WHERE id = :j"
            ),
            {"j": job_id},
        )


def agent_fn(worker: AgentWorker) -> Callable[[RunRequest], RunResult]:
    return lambda req: asyncio.run(worker.run(req))


def ledger_state(owner_engine: Engine, inv: Invoice) -> tuple[int, int]:
    with owner_engine.connect() as c:
        bills = c.execute(
            text("SELECT count(*) FROM bills WHERE invoice_number = :n"), {"n": inv.invoice_number}
        ).scalar_one()
        flags = c.execute(
            text(
                "SELECT count(*) FROM bill_flags f JOIN bills b ON b.id = f.bill_id WHERE b.invoice_number = :n"
            ),
            {"n": inv.invoice_number},
        ).scalar_one()
    return int(bills), int(flags)


def test_no_crash_baseline(
    queue: Queue,
    worker: AgentWorker,
    tmp_path: Path,
    invoice: tuple[Path, Invoice],
    owner_engine: Engine,
) -> None:
    job_id = queued(queue, tmp_path, invoice[0])
    assert Dispatcher(queue, agent_fn(worker), "d1").run_once()
    job = queue.get(job_id)
    assert job.state == "needs_review" and job.reasons == ["bank_mismatch"] and job.bill_id
    assert ledger_state(owner_engine, invoice[1]) == (1, 1)


def test_dispatcher_dies_after_claim(
    queue: Queue,
    worker: AgentWorker,
    tmp_path: Path,
    invoice: tuple[Path, Invoice],
    jobs_owner: Engine,
    owner_engine: Engine,
) -> None:
    job_id = queued(queue, tmp_path, invoice[0])
    assert queue.claim("dead-dispatcher") is not None  # claimed, then the process died
    expire_lease(jobs_owner, job_id)
    assert Dispatcher(queue, agent_fn(worker), "d2").run_once()
    assert queue.get(job_id).state == "needs_review"
    assert ledger_state(owner_engine, invoice[1]) == (1, 1)


def test_agent_dies_after_draft_before_reply(
    queue: Queue,
    worker: AgentWorker,
    tmp_path: Path,
    invoice: tuple[Path, Invoice],
    owner_engine: Engine,
) -> None:
    job_id = queued(queue, tmp_path, invoice[0])
    real_call = worker.gateway.call

    def die_after_draft(tool: str, args: dict[str, Any], job: str) -> ToolResult:
        r = real_call(tool, args, job)
        if tool == "create_draft_bill":
            raise OSError("agent container killed")
        return r

    worker.gateway.call = die_after_draft  # type: ignore[method-assign,assignment]
    d = Dispatcher(queue, agent_fn(worker), "d1")
    assert d.run_once()  # agent call failed -> retry_later
    assert queue.get(job_id).state == "masked" and ledger_state(owner_engine, invoice[1])[0] == 1
    worker.gateway.call = real_call  # type: ignore[method-assign]
    assert d.run_once()
    job = queue.get(job_id)
    assert job.state == "needs_review" and job.attempts == 2
    assert ledger_state(owner_engine, invoice[1]) == (1, 1)  # same bill, one flag


def test_dispatcher_dies_after_agent_finished(
    queue: Queue,
    worker: AgentWorker,
    tmp_path: Path,
    invoice: tuple[Path, Invoice],
    jobs_owner: Engine,
    owner_engine: Engine,
) -> None:
    """The agent did all the work, but the result was never recorded. The rerun must not duplicate."""
    job_id = queued(queue, tmp_path, invoice[0])
    job = queue.claim("dying")
    assert job is not None
    agent_fn(worker)(
        RunRequest(job_id=job.id, source_sha256=job.source_sha256, text=job.masked_text or "")
    )
    expire_lease(jobs_owner, job_id)  # died before queue.complete()
    assert Dispatcher(queue, agent_fn(worker), "d2").run_once()
    assert queue.get(job_id).state == "needs_review"
    bills, flags = ledger_state(owner_engine, invoice[1])
    assert bills == 1  # no duplicate bill
    assert flags == 2  # known limit: the flag is added again on rerun (flags are not idempotent)


def test_stale_dispatcher_result_is_ignored(
    queue: Queue,
    worker: AgentWorker,
    tmp_path: Path,
    invoice: tuple[Path, Invoice],
    jobs_owner: Engine,
) -> None:
    job_id = queued(queue, tmp_path, invoice[0])
    queue.claim("slow")
    expire_lease(jobs_owner, job_id)
    assert Dispatcher(queue, agent_fn(worker), "fast").run_once()
    assert queue.complete(job_id, "slow", "done", bill_id=999) is False
    assert queue.get(job_id).bill_id != 999


def test_agent_keeps_failing_dead_letters(
    queue: Queue, tmp_path: Path, invoice: tuple[Path, Invoice], owner_engine: Engine
) -> None:
    job_id = queued(queue, tmp_path, invoice[0])

    def broken(_: RunRequest) -> RunResult:
        raise OSError("connection refused")

    d = Dispatcher(queue, broken, "d")
    for _ in range(3):
        assert d.run_once()
    job = queue.get(job_id)
    assert job.state == "failed" and "dead letter" in (job.last_error or "")
    assert ledger_state(owner_engine, invoice[1]) == (0, 0)


def test_garbage_from_agent_is_not_trusted(
    queue: Queue, tmp_path: Path, invoice: tuple[Path, Invoice]
) -> None:
    job_id = queued(queue, tmp_path, invoice[0])

    def liar(_: RunRequest) -> RunResult:
        return RunResult.model_validate_json(b'{"outcome": "paid", "bill_id": -1}')

    Dispatcher(queue, liar, "d").run_once()
    assert queue.get(job_id).state == "masked"  # refused -> retried later, not recorded


def test_same_pdf_dropped_twice_one_bill(
    queue: Queue,
    worker: AgentWorker,
    tmp_path: Path,
    invoice: tuple[Path, Invoice],
    owner_engine: Engine,
) -> None:
    first = queued(queue, tmp_path, invoice[0])
    inbox2 = tmp_path / "inbox2"
    inbox2.mkdir()
    (inbox2 / "again.pdf").write_bytes(invoice[0].read_bytes())
    second = Intake(queue, inbox2, protect=mask_only).handle(inbox2 / "again.pdf")
    assert first == second
    d = Dispatcher(queue, agent_fn(worker), "d")
    while d.run_once():
        pass
    assert ledger_state(owner_engine, invoice[1])[0] == 1
    assert hashlib.sha256(invoice[0].read_bytes()).hexdigest() == queue.get(first).source_sha256


def test_rate_limit_defers_without_burning_attempts(
    queue: Queue, tmp_path: Path, invoice: tuple[Path, Invoice], jobs_owner: Engine
) -> None:
    job_id = queued(queue, tmp_path, invoice[0])

    def throttled(_: RunRequest) -> RunResult:
        return RunResult(
            outcome="defer", retry_after_seconds=60, detail="search_supplier: rate_limited"
        )

    now = {"t": 0.0}
    d = Dispatcher(queue, throttled, "d", clock=lambda: now["t"])
    for _ in range(5):
        assert d.run_once()
        now["t"] += 61  # past the dispatcher pause
        with jobs_owner.begin() as c:
            c.execute(text("UPDATE jobs SET next_attempt_at = now() WHERE id = :j"), {"j": job_id})
    job = queue.get(job_id)
    assert job.state == "masked" and job.attempts == 0  # still alive after 5 throttles


def test_each_run_gets_its_own_gateway_job_id(
    queue: Queue, tmp_path: Path, invoice: tuple[Path, Invoice], jobs_owner: Engine
) -> None:
    job_id = queued(queue, tmp_path, invoice[0])
    runs: list[int] = []

    def agent(req: RunRequest) -> RunResult:
        runs.append(req.attempt)
        return (
            RunResult(outcome="defer", retry_after_seconds=1, detail="rate_limited")
            if len(runs) < 3
            else RunResult(outcome="done", bill_id=1)
        )

    d = Dispatcher(queue, agent, "d")
    while queue.get(job_id).state != "done":
        d.run_once()
        with jobs_owner.begin() as c:
            c.execute(text("UPDATE jobs SET next_attempt_at = now() WHERE id = :j"), {"j": job_id})
    assert runs == [1, 2, 3]  # distinct run numbers despite deferrals keeping attempts at 1


def test_no_claims_while_agent_is_down(
    queue: Queue, tmp_path: Path, invoice: tuple[Path, Invoice]
) -> None:
    """An outage must not burn attempts: the dispatcher waits instead of claiming."""
    job_id = queued(queue, tmp_path, invoice[0])
    calls: list[str] = []

    def never(_: RunRequest) -> RunResult:
        calls.append("x")
        raise OSError("refused")

    d = Dispatcher(queue, never, "d", agent_ready=lambda: False)
    for _ in range(10):
        assert d.run_once() is False
    job = queue.get(job_id)
    assert calls == [] and job.state == "masked" and job.attempts == 0


def test_back_pressure_pauses_the_dispatcher(
    queue: Queue, tmp_path: Path, invoice: tuple[Path, Invoice]
) -> None:
    """When every provider is busy, the dispatcher waits instead of deferring job after job."""
    job_id = queued(queue, tmp_path, invoice[0])
    now = {"t": 1000.0}
    calls: list[str] = []

    def busy(req: RunRequest) -> RunResult:
        calls.append(req.job_id)
        return RunResult(outcome="defer", retry_after_seconds=30, detail="providers busy")

    d = Dispatcher(queue, busy, "d", clock=lambda: now["t"])
    assert d.run_once() is True
    for _ in range(5):
        assert d.run_once() is False  # paused: nothing claimed
    now["t"] += 31
    assert len(calls) == 1 and queue.get(job_id).defers == 1
