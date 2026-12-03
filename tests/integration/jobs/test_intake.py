"""Intake: checks, extraction limits, outcomes, duplicate files, crash resume."""

import json
import sys
from pathlib import Path

import pytest
from sqlalchemy import Engine

from data_gen.invoices.generator import generate
from services.jobs.extract import Extracted, ExtractionError, extract
from services.jobs.intake import Intake
from services.jobs.queue import Queue
from services.masker.masker import MaskResult, mask

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def invoices(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("gen")
    generate(out, count=22, seed=7)
    return out


def pick(invoices: Path, variant: str) -> Path:
    return next(p for p in sorted(invoices.rglob("*.pdf")) if variant in p.name)


class FakeVault:
    """Records what intake stores; can fail on demand."""

    def __init__(self) -> None:
        self.stored: dict[str, MaskResult] = {}
        self.fail = False

    def put(self, job_id: str, masked: MaskResult) -> int:
        if self.fail:
            raise ConnectionError("vault down")
        self.stored[job_id] = masked
        return len(masked.values)


def protector(vault: FakeVault):  # type: ignore[no-untyped-def]
    def protect(job_id: str, raw: str) -> str:
        r = mask(raw)
        vault.put(job_id, r)
        return r.text

    return protect


@pytest.fixture
def vault() -> FakeVault:
    return FakeVault()


@pytest.fixture
def intake(jobs_app: Engine, tmp_path: Path, vault: FakeVault) -> Intake:
    return Intake(Queue(jobs_app), tmp_path, protect=protector(vault))


def drop(intake: Intake, src: Path, name: str | None = None) -> Path:
    dst = intake.inbox / (name or src.name)
    dst.write_bytes(src.read_bytes())
    return dst


def test_clean_invoice_is_queued(intake: Intake, invoices: Path) -> None:
    drop(intake, pick(invoices, "clean"))
    assert intake.scan_once() == 1
    job = intake.queue.claim("w")
    assert job is not None
    assert "SYN-26" in (job.masked_text or "")
    assert list((intake.inbox / "processed").iterdir())
    assert not list(intake.inbox.glob("*.pdf"))


def test_stored_text_is_masked_and_values_go_to_the_vault(
    intake: Intake, invoices: Path, vault: FakeVault
) -> None:
    src = pick(invoices, "clean")
    truth = next(
        d
        for d in json.loads((invoices / "dev" / "ground_truth.json").read_text())
        if d["file"] == src.name
    )
    job_id = intake.handle(drop(intake, src))
    job = intake.queue.get(job_id)
    assert job.state == "masked"
    for f in ("bank_account", "email", "phone", "tax_id", "contact"):
        assert truth[f].replace(" ", "") not in (job.masked_text or "").replace(" ", "")
    assert truth["bank_account"] in vault.stored[job_id].values.values()
    assert truth["supplier_name"] in (job.masked_text or "")  # company names stay readable


def test_vault_outage_leaves_the_file_for_the_next_scan(
    intake: Intake, invoices: Path, vault: FakeVault
) -> None:
    vault.fail = True
    path = drop(intake, pick(invoices, "clean"))
    with pytest.raises(ConnectionError):
        intake.handle(path)
    assert path.exists()
    vault.fail = False
    job_id = intake.handle(path)
    assert intake.queue.get(job_id).state == "masked"
    assert not path.exists()


def test_job_goes_from_received_to_masked_in_one_step(
    intake: Intake, invoices: Path, jobs_app: Engine
) -> None:
    from sqlalchemy import text

    job_id = intake.handle(drop(intake, pick(invoices, "clean")))
    with jobs_app.connect() as c:
        states = [
            r[0]
            for r in c.execute(
                text("SELECT to_state FROM job_events WHERE job_id = :j ORDER BY id"), {"j": job_id}
            )
        ]
    assert states == ["received", "masked"]


def test_scan_goes_to_review(intake: Intake, invoices: Path) -> None:
    job_id = intake.handle(drop(intake, pick(invoices, "scanned")))
    job = intake.queue.get(job_id)
    assert job.state == "needs_review" and job.reasons == ["no_text_layer"]
    assert list((intake.inbox / "rejected").iterdir())
    # Scans never go to a model: the job never reaches "masked", so no worker can claim it.
    assert intake.queue.claim("w1") is None


@pytest.mark.parametrize(
    ("name", "content", "reason"),
    [
        ("evil.pdf", b"MZ\x90\x00 not a pdf at all" * 10, "not_pdf"),
        ("invoice.exe", b"%PDF-1.7\n", "not_pdf"),
        ("broken.pdf", b"%PDF-1.7\n" + b"\x00garbage" * 200, "unreadable_pdf"),
    ],
)
def test_hostile_files_quarantined(intake: Intake, name: str, content: bytes, reason: str) -> None:
    p = intake.inbox / name
    p.write_bytes(content)
    job = intake.queue.get(intake.handle(p))
    assert job.state == "quarantined"
    assert job.reasons[0] in (reason, "parser_crashed")


def test_oversized_file_quarantined(intake: Intake) -> None:
    p = intake.inbox / "huge.pdf"
    p.write_bytes(b"%PDF-1.7\n" + b"0" * (5 * 1024 * 1024 + 1))
    assert intake.queue.get(intake.handle(p)).reasons == ["file_too_large"]


def test_parser_timeout_quarantined(jobs_app: Engine, tmp_path: Path, invoices: Path) -> None:
    def hanging(_: Path) -> Extracted:
        raise ExtractionError("parser_timeout")

    intake = Intake(Queue(jobs_app), tmp_path, protect=protector(FakeVault()), extractor=hanging)
    job = intake.queue.get(intake.handle(drop(intake, pick(invoices, "clean"))))
    assert job.state == "quarantined" and job.reasons == ["parser_timeout"]


def test_too_many_pages(tmp_path: Path) -> None:
    from fpdf import FPDF

    pdf = FPDF()
    for _ in range(11):
        pdf.add_page()
        pdf.set_font("Helvetica", size=10)
        pdf.cell(0, 10, "page")
    p = tmp_path / "long.pdf"
    p.write_bytes(bytes(pdf.output()))
    with pytest.raises(ExtractionError) as e:
        extract(p)
    assert e.value.reason == "too_many_pages"


def test_same_file_twice_one_job(intake: Intake, invoices: Path) -> None:
    src = pick(invoices, "clean")
    first = intake.handle(drop(intake, src))
    second = intake.handle(drop(intake, src, name="resent-copy.pdf"))
    assert first == second


def test_crash_after_enqueue_resumes(jobs_app: Engine, tmp_path: Path, invoices: Path) -> None:
    """Intake died after creating the job: the next scan finishes it instead of skipping it."""
    calls = {"n": 0}

    def crash_once(p: Path) -> Extracted:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("killed")
        return extract(p)

    intake = Intake(Queue(jobs_app), tmp_path, protect=protector(FakeVault()), extractor=crash_once)
    path = drop(intake, pick(invoices, "clean"))
    with pytest.raises(RuntimeError):
        intake.handle(path)
    assert path.exists()  # still in the inbox
    job_id = intake.handle(path)
    assert intake.queue.get(job_id).state == "masked"


def test_partial_and_hidden_files_ignored(intake: Intake) -> None:
    (intake.inbox / "upload.pdf.part").write_bytes(b"%PDF-")
    (intake.inbox / ".hidden.pdf").write_bytes(b"%PDF-")
    assert intake.scan_once() == 0


def test_parser_child_runs_with_resource_limits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The child that parses hostile PDFs gets CPU, memory and file-handle limits."""

    from services.jobs import extract as ex

    probe = (
        "import json, resource as r; "
        "print(json.dumps({'pages': 1, 'text': json.dumps([r.getrlimit(r.RLIMIT_CPU)[0], "
        "r.getrlimit(r.RLIMIT_AS)[0], r.getrlimit(r.RLIMIT_NOFILE)[0]])}))"
    )
    monkeypatch.setattr(ex, "_argv", lambda _p: [sys.executable, "-c", probe])
    got = ex.extract(tmp_path / "x.pdf")
    assert json.loads(got.text) == [ex.CPU_SECONDS, ex.MEMORY_BYTES, 64]


def test_parser_child_cannot_read_caller_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:

    from services.jobs import extract as ex

    monkeypatch.setenv("JOBS_APP_PASSWORD", "must-not-leak")
    probe = (
        "import json, os; print(json.dumps({'pages': 1, 'text': json.dumps(sorted(os.environ))}))"
    )
    monkeypatch.setattr(ex, "_argv", lambda _p: [sys.executable, "-c", probe])
    env = json.loads(ex.extract(tmp_path / "x.pdf").text)
    assert "JOBS_APP_PASSWORD" not in env
