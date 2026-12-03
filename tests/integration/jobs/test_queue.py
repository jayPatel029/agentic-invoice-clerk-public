"""Jobs queue: dedupe by file hash, SKIP LOCKED claims, leases, fencing, backoff, dead letter."""

import threading
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from services.jobs.queue import Queue

pytestmark = pytest.mark.integration


def sha(n: int) -> str:
    return f"{n:064x}"


@pytest.fixture
def q(jobs_app: Engine) -> Iterator[Queue]:
    yield Queue(jobs_app, lease_seconds=60, backoff_base_seconds=5, backoff_cap_seconds=300)


def ready(q: Queue, n: int, text_: str = "invoice text") -> str:
    job_id, created = q.enqueue(sha(n), f"f{n}.pdf", size_bytes=100)
    assert created
    q.mark_masked(job_id, text_, pages=1)
    return job_id


def events(jobs_app: Engine, job_id: str) -> list[str]:
    with jobs_app.connect() as c:
        return [
            r[0]
            for r in c.execute(
                text("SELECT to_state FROM job_events WHERE job_id = :j ORDER BY id"), {"j": job_id}
            )
        ]


def test_same_file_twice_makes_one_job(q: Queue) -> None:
    first, created = q.enqueue(sha(1), "a.pdf", size_bytes=10)
    again, created_again = q.enqueue(sha(1), "copy-of-a.pdf", size_bytes=10)
    assert created and not created_again and first == again


def test_claim_returns_ready_job_and_sets_lease(q: Queue, jobs_app: Engine) -> None:
    job_id = ready(q, 1)
    job = q.claim("w1")
    assert (
        job is not None
        and job.id == job_id
        and job.attempts == 1
        and job.masked_text == "invoice text"
    )
    assert q.claim("w2") is None  # leased
    assert events(jobs_app, job_id) == ["received", "masked", "processing"]


def test_not_ready_states_are_not_claimed(q: Queue) -> None:
    q.enqueue(sha(1), "a.pdf", size_bytes=10)  # only received
    assert q.claim("w1") is None


def test_concurrent_claimers_get_different_jobs(q: Queue) -> None:
    ids = {ready(q, n) for n in range(10)}
    got: list[str] = []
    lock = threading.Lock()

    def worker(name: str) -> None:
        while (job := q.claim(name)) is not None:
            with lock:
                got.append(job.id)

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(got) == sorted(ids)  # each job exactly once


def test_expired_lease_is_reclaimed(q: Queue, jobs_owner: Engine) -> None:
    job_id = ready(q, 1)
    assert q.claim("dead-worker") is not None
    with jobs_owner.begin() as c:
        c.execute(
            text("UPDATE jobs SET lease_until = now() - interval '1 second' WHERE id = :j"),
            {"j": job_id},
        )
    job = q.claim("w2")
    assert job is not None and job.id == job_id and job.attempts == 2


def test_stale_worker_cannot_complete(q: Queue, jobs_owner: Engine) -> None:
    """Fencing: after the lease moved to another worker, the old one's result is refused."""
    job_id = ready(q, 1)
    q.claim("old")
    with jobs_owner.begin() as c:
        c.execute(
            text("UPDATE jobs SET lease_until = now() - interval '1 second' WHERE id = :j"),
            {"j": job_id},
        )
    q.claim("new")
    assert q.complete(job_id, "old", "done", bill_id=1) is False
    assert q.complete(job_id, "new", "done", bill_id=7) is True
    assert q.get(job_id).bill_id == 7


def test_complete_records_outcome(q: Queue) -> None:
    job_id = ready(q, 1)
    q.claim("w")
    assert q.complete(
        job_id, "w", "needs_review", reasons=["bank_mismatch"], bill_id=3, result={"x": 1}
    )
    job = q.get(job_id)
    assert job.state == "needs_review" and job.reasons == ["bank_mismatch"] and job.bill_id == 3
    assert job.lease_owner is None


def test_complete_rejects_non_final_state(q: Queue) -> None:
    job_id = ready(q, 1)
    q.claim("w")
    with pytest.raises(ValueError):
        q.complete(job_id, "w", "processing")


def test_retry_backs_off_then_dead_letters(q: Queue, jobs_owner: Engine) -> None:
    job_id = ready(q, 1)
    delays = []
    for _ in range(3):
        assert q.claim("w") is not None
        q.retry_later(job_id, "w", "agent timeout")
        with jobs_owner.begin() as c:
            row = c.execute(
                text(
                    "SELECT state, extract(epoch FROM next_attempt_at - now()) AS d FROM jobs WHERE id = :j"
                ),
                {"j": job_id},
            ).one()
            delays.append(round(row.d))
            c.execute(text("UPDATE jobs SET next_attempt_at = now() WHERE id = :j"), {"j": job_id})
    job = q.get(job_id)
    assert delays[:2] == [5, 10]  # exponential backoff
    assert job.state == "failed" and "attempts" in (
        job.last_error or ""
    )  # dead letter after max attempts
    assert q.claim("w") is None


def test_expired_lease_after_last_attempt_dead_letters(q: Queue, jobs_owner: Engine) -> None:
    job_id = ready(q, 1)
    for _ in range(3):
        assert q.claim("w") is not None
        with jobs_owner.begin() as c:
            c.execute(
                text("UPDATE jobs SET lease_until = now() - interval '1 second' WHERE id = :j"),
                {"j": job_id},
            )
    assert q.claim("w") is None
    assert q.get(job_id).state == "failed"


def test_intake_rejection_goes_straight_to_review(q: Queue) -> None:
    job_id, _ = q.enqueue(sha(1), "scan.pdf", size_bytes=10)
    q.finish_at_intake(job_id, "needs_review", ["no_text_layer"])
    job = q.get(job_id)
    assert job.state == "needs_review" and job.reasons == ["no_text_layer"]


def test_app_role_cannot_delete_or_rewrite_history(q: Queue, jobs_app: Engine) -> None:
    ready(q, 1)
    with jobs_app.connect() as c, pytest.raises(DBAPIError, match="permission denied"):
        c.execute(text("DELETE FROM jobs"))
    with jobs_app.connect() as c, pytest.raises(DBAPIError, match="permission denied"):
        c.execute(text("UPDATE job_events SET to_state = 'done'"))


def test_state_and_lease_constraints(jobs_app: Engine) -> None:
    with jobs_app.begin() as c, pytest.raises(IntegrityError):
        c.execute(
            text(
                "INSERT INTO jobs (source_sha256, filename, size_bytes, state) VALUES (:s, 'x', 1, 'paid')"
            ),
            {"s": sha(9)},
        )
    with jobs_app.begin() as c, pytest.raises(IntegrityError):  # processing without a lease
        c.execute(
            text(
                "INSERT INTO jobs (source_sha256, filename, size_bytes, state) VALUES (:s, 'x', 1, 'processing')"
            ),
            {"s": sha(9)},
        )


def test_defer_keeps_the_attempt_and_delays(q: Queue, jobs_owner: Engine) -> None:
    job_id = ready(q, 1)
    for _ in range(5):
        assert q.claim("w") is not None
        assert q.defer(job_id, "w", 60, "rate_limited")
        with jobs_owner.begin() as c:
            row = c.execute(
                text(
                    "SELECT state, attempts, defers, extract(epoch FROM next_attempt_at - now()) AS d FROM jobs WHERE id = :j"
                ),
                {"j": job_id},
            ).one()
            c.execute(text("UPDATE jobs SET next_attempt_at = now() WHERE id = :j"), {"j": job_id})
        assert row.state == "masked" and row.attempts == 0 and round(row.d) == 60
    assert q.get(job_id).state == "masked"  # five deferrals never dead-letter


def test_too_many_defers_dead_letters(jobs_app: Engine, jobs_owner: Engine) -> None:
    q = Queue(jobs_app, max_defers=3)
    job_id = ready(q, 1)
    for _ in range(3):
        assert q.claim("w") is not None
        q.defer(job_id, "w", 1, "halted")
        with jobs_owner.begin() as c:
            c.execute(text("UPDATE jobs SET next_attempt_at = now() WHERE id = :j"), {"j": job_id})
    job = q.get(job_id)
    assert job.state == "failed" and "deferred" in (job.last_error or "")


def test_stale_worker_cannot_defer(q: Queue, jobs_owner: Engine) -> None:
    job_id = ready(q, 1)
    q.claim("old")
    with jobs_owner.begin() as c:
        c.execute(
            text("UPDATE jobs SET lease_until = now() - interval '1 second' WHERE id = :j"),
            {"j": job_id},
        )
    q.claim("new")
    assert q.defer(job_id, "old", 60, "rate_limited") is False


def test_jobs_table_has_no_raw_text_column(jobs_app: Engine) -> None:
    """M5: only masked text is stored. The raw extracted text never reaches the jobs DB."""
    with jobs_app.connect() as c:
        cols = {
            r[0]
            for r in c.execute(
                text("SELECT column_name FROM information_schema.columns WHERE table_name = 'jobs'")
            )
        }
    assert "masked_text" in cols and "text" not in cols
