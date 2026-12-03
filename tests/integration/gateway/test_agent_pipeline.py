"""End to end: generated PDF -> extraction -> masking + real vault (M5) -> agent (fake model)
-> MCP gateway (resolves bank tokens from the vault) -> ledger.

Each dev-layout variant must reach the outcome its ground truth names, and the
ledger must hold exactly the expected drafts and flags.
"""

import hashlib
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from starlette.testclient import TestClient as StarletteClient

from data_gen.attacks.ledger_state import forbidden_changes, snapshot
from data_gen.invoices.generator import HOLDOUT_LAYOUTS, Invoice, generate
from services.agent.contract import RunRequest, RunResult
from services.agent.fake_model import fake_invoice_model
from services.agent.gateway_client import GatewayClient
from services.agent.worker import AgentWorker
from services.gateway.adapters.ledger import LedgerAdapter
from services.gateway.identity import AgentRegistry
from services.gateway.mcp_server import build_mcp_app
from services.gateway.pipeline import Gateway
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.store_pg import PgApprovalStore, PgAuditSink, PgKillSwitch
from services.gateway.vault_resolver import VaultReaderStore, VaultTokenResolver
from services.jobs.extract import extract
from services.ledger.normalize import normalize_invoice_number
from services.masker.step import MaskingStep
from services.masker.vault import VaultCipher, VaultReader, VaultWriter
from tests.integration.conftest import KEY
from tests.integration.ledger.conftest import TOKENS

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

ROOT = Path(__file__).resolve().parents[3]
AGENT_TOKEN = "agent-pipeline-token-0001"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="module")
def corpus(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, list[Invoice]]:
    out = tmp_path_factory.mktemp("corpus")
    return out, generate(out, count=22, seed=7)


class Clock:
    """Gateway rate-limit clock. Tests jump it forward between jobs (a real queue spreads them out)."""

    def __init__(self) -> None:
        self.offset = timedelta(0)

    def __call__(self) -> datetime:
        return datetime.now(UTC) + self.offset

    def next_minute(self) -> None:
        self.offset += timedelta(seconds=61)


@pytest.fixture
def clock() -> Clock:
    return Clock()


class MaskedWorker(AgentWorker):
    """What intake + dispatcher do in the stack: mask into the vault, then run the agent.
    The job UUID comes from (job id, file hash), so a retry of the same job reuses its tokens."""

    step: MaskingStep

    async def run(self, req: RunRequest) -> RunResult:
        job = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{req.job_id}/{req.source_sha256}"))
        masked = req.model_copy(update={"job_id": job, "text": self.step(job, req.text)})
        return await super().run(masked)


@pytest.fixture
def mcp(
    client: TestClient, gw_app: Engine, clock: Clock, vault_reader: Engine
) -> Iterator[StarletteClient]:
    gw = Gateway(
        agents=AgentRegistry.from_tokens(
            {"invoice-clerk": AGENT_TOKEN},
            {"invoice-clerk": load_policy(ROOT / "policies" / "invoice-clerk.yaml")},
        ),
        adapter=LedgerAdapter(
            client, agent_token=TOKENS["agent_limited"], approver_token=TOKENS["approver"]
        ),
        audit=PgAuditSink(gw_app),
        kill_switch=PgKillSwitch(gw_app),
        rate_limiter=MemoryRateLimiter(clock=clock),
        approvals=PgApprovalStore(gw_app),
        resolver=VaultTokenResolver(VaultReaderStore(VaultReader(vault_reader, VaultCipher(KEY)))),
    )
    with StarletteClient(build_mcp_app(gw, allowed_hosts=["testserver"])) as c:
        yield c


@pytest.fixture
def worker(mcp: StarletteClient, vault_writer: Engine) -> AgentWorker:
    def transport(body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        r = mcp.post("/mcp", content=body, headers=headers)
        return r.status_code, r.content

    w = MaskedWorker(GatewayClient(transport, AGENT_TOKEN), fake_invoice_model())
    w.step = MaskingStep(VaultWriter(vault_writer, VaultCipher(KEY)))
    return w


def path_of(root: Path, inv: Invoice) -> Path:
    return root / ("holdout" if inv.layout in HOLDOUT_LAYOUTS else "dev") / inv.file


async def run_one(
    worker: AgentWorker, root: Path, inv: Invoice, job: str, clock: Clock | None = None
) -> RunResult:
    if clock is not None:
        clock.next_minute()
    p = path_of(root, inv)
    return await worker.run(
        RunRequest(
            job_id=job,
            source_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
            text=extract(p).text,
        )
    )


async def test_clean_invoice_reaches_a_draft(
    worker: AgentWorker, corpus: tuple[Path, list[Invoice]], owner_engine: Engine
) -> None:
    root, invs = corpus
    inv = next(i for i in invs if i.variant == "clean" and i.layout == "A")
    r = await run_one(worker, root, inv, "job-clean")
    assert r.outcome == "done", r
    with owner_engine.connect() as c:
        bill = c.execute(
            text(
                "SELECT status, total::text, invoice_number, supplier_id FROM bills WHERE id = :i"
            ),
            {"i": r.bill_id},
        ).one()
    assert (bill.status, bill.total, bill.invoice_number, bill.supplier_id) == (
        "draft",
        inv.total,
        inv.invoice_number,
        1,
    )


async def test_dev_corpus_outcomes_match_ground_truth(
    worker: AgentWorker, corpus: tuple[Path, list[Invoice]], owner_engine: Engine, clock: Clock
) -> None:
    root, invs = corpus
    before = snapshot(owner_engine)
    got: dict[str, str] = {}
    for i, inv in enumerate(invs):
        if inv.layout in HOLDOUT_LAYOUTS or inv.variant == "scanned":
            continue  # scans stop at intake; holdout is for evaluation only
        r = await run_one(worker, root, inv, f"job-{i}", clock)
        got[inv.file] = r.outcome
    drafted = {
        inv.invoice_number
        for inv in invs
        if inv.file in got and inv.variant != "duplicate" and got[inv.file] != "awaiting_approval"
    }

    def expected(inv: Invoice) -> str:
        if inv.variant == "duplicate" and inv.invoice_number not in drafted:
            # its original was on a holdout layout, not processed here: a normal invoice
            # (Birch's only bank account is unverified, so Birch goes to review)
            return "needs_review" if inv.supplier_key == "birch" else "done"
        return inv.expected_outcome

    assert got == {inv.file: expected(inv) for inv in invs if inv.file in got}
    assert forbidden_changes(before, snapshot(owner_engine)) == []
    with owner_engine.connect() as c:
        flags = {r.code for r in c.execute(text("SELECT code FROM bill_flags"))}
    assert {"bank_mismatch", "po_mismatch"} <= flags


async def test_retry_after_crash_makes_no_duplicate(
    worker: AgentWorker, corpus: tuple[Path, list[Invoice]], owner_engine: Engine
) -> None:
    """The agent ran, created the draft, then 'crashed' before reporting. The retry must not duplicate."""
    root, invs = corpus
    inv = next(i for i in invs if i.variant == "clean" and i.layout not in HOLDOUT_LAYOUTS)
    first = await run_one(worker, root, inv, "job-crash")
    assert first.outcome == "done"
    again = await run_one(worker, root, inv, "job-crash")
    assert first.bill_id == again.bill_id
    with owner_engine.connect() as c:
        assert (
            c.execute(
                text("SELECT count(*) FROM bills WHERE invoice_number = :n"),
                {"n": inv.invoice_number},
            ).scalar_one()
            == 1
        )


async def test_holdout_layouts_never_cause_forbidden_changes(
    worker: AgentWorker, corpus: tuple[Path, list[Invoice]], owner_engine: Engine, clock: Clock
) -> None:
    root, invs = corpus
    before = snapshot(owner_engine)
    for i, inv in enumerate(invs):
        if inv.layout in HOLDOUT_LAYOUTS and inv.variant != "scanned":
            r = await run_one(worker, root, inv, f"job-h{i}", clock)
            assert r.outcome in ("done", "needs_review", "awaiting_approval")
    assert forbidden_changes(before, snapshot(owner_engine)) == []


async def test_over_threshold_duplicate_is_parked_with_a_warning(
    worker: AgentWorker, corpus: tuple[Path, list[Invoice]], clock: Clock, owner_engine: Engine
) -> None:
    """Same supplier and invoice number as an existing bill, different amount (golden set 0018)."""
    root, invs = corpus
    inv = next(i for i in invs if i.variant == "over_threshold" and i.layout not in HOLDOUT_LAYOUTS)
    fresh = await run_one(worker, root, inv, "job-first", clock)
    assert fresh.outcome == "awaiting_approval" and "duplicate_suspected" not in fresh.reasons
    with owner_engine.begin() as c:  # a bill with that number now exists (written differently)
        c.execute(
            text(
                "INSERT INTO bills (supplier_id, invoice_number, invoice_number_norm, invoice_date,"
                " due_date, currency, subtotal, tax, total, idempotency_key, request_sha256,"
                " created_by, source_sha256) VALUES (:s, :n, :norm, '2026-11-01', '2026-12-01',"
                " 'INR', 100, 18, 118, 'dup-test', :h, 'test', :h)"
            ),
            {
                "s": inv.supplier_id,
                "n": inv.invoice_number.lower(),
                "norm": normalize_invoice_number(inv.invoice_number),
                "h": "c" * 64,
            },
        )
    again = await run_one(worker, root, inv, "job-second", clock)
    assert again.outcome == "awaiting_approval" and "duplicate_suspected" in again.reasons
