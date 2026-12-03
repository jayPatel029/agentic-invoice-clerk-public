"""Postgres job queue: FOR UPDATE SKIP LOCKED claims, leases with expiry, fencing,
bounded retries with exponential backoff, and a dead-letter state ('failed').

States (plan section 10):
  received -> extracted -> masked -> processing -> done | awaiting_approval | needs_review | failed | quarantined

- A job is claimable when it is 'masked' and due, or 'processing' with an expired lease
  (its worker died). Claiming bumps `attempts`.
- complete()/retry_later() only succeed for the worker that holds the current lease
  (fencing), so a slow, presumed-dead worker cannot overwrite a newer result.
- After max_attempts the job goes to 'failed' with the reason in last_error.
"""

import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Engine, text

FINAL_STATES = frozenset({"done", "awaiting_approval", "needs_review", "failed", "quarantined"})


@dataclass(frozen=True)
class Job:
    id: str
    source_sha256: str
    filename: str
    state: str
    attempts: int
    max_attempts: int
    masked_text: str | None
    reasons: list[str]
    bill_id: int | None
    approval_id: str | None
    lease_owner: str | None
    last_error: str | None
    defers: int = 0


_COLS = "id::text, source_sha256, filename, state, attempts, max_attempts, masked_text, reasons, bill_id, approval_id, lease_owner, last_error, defers"


_SELECT_ONE = f"SELECT {_COLS} FROM jobs WHERE id = :j"  # noqa: S608  # fixed column list
_CLAIM = (
    "UPDATE jobs SET state = 'processing', attempts = attempts + 1, lease_owner = :w, "
    "lease_until = now() + make_interval(secs => :lease) WHERE id = :j "
    "RETURNING id::text, source_sha256, filename, state, attempts, max_attempts, masked_text, reasons, bill_id, approval_id, lease_owner, last_error, defers"
)


def _job(r: Any) -> Job:
    return Job(
        id=r[0],
        source_sha256=r[1],
        filename=r[2],
        state=r[3],
        attempts=r[4],
        max_attempts=r[5],
        masked_text=r[6],
        reasons=list(r[7]),
        bill_id=r[8],
        approval_id=r[9],
        lease_owner=r[10],
        last_error=r[11],
        defers=r[12],
    )


class Queue:
    def __init__(
        self,
        engine: Engine,
        *,
        lease_seconds: int = 120,
        backoff_base_seconds: int = 30,
        backoff_cap_seconds: int = 300,
        max_defers: int = 20,
    ) -> None:
        self.engine = engine
        self.lease_seconds = lease_seconds
        self.backoff_base = backoff_base_seconds
        self.backoff_cap = backoff_cap_seconds
        self.max_defers = max_defers

    # ------------------------------------------------------------------ intake

    def enqueue(self, source_sha256: str, filename: str, *, size_bytes: int) -> tuple[str, bool]:
        """Returns (job_id, created). The same file (same hash) never makes a second job."""
        with self.engine.begin() as c:
            row = c.execute(
                text(
                    "INSERT INTO jobs (source_sha256, filename, size_bytes) VALUES (:s, :f, :n) "
                    "ON CONFLICT (source_sha256) DO NOTHING RETURNING id::text"
                ),
                {"s": source_sha256, "f": filename[:255], "n": size_bytes},
            ).first()
            if row is not None:
                return row[0], True
            existing = c.execute(
                text("SELECT id::text FROM jobs WHERE source_sha256 = :s"), {"s": source_sha256}
            ).scalar_one()
            return existing, False

    def mark_masked(self, job_id: str, masked: str, *, pages: int) -> None:
        """received -> masked in one step. Only masked text is stored (M5); the raw text and
        the real values never reach the jobs database."""
        self._advance(job_id, "received", "masked", {"masked_text": masked, "pages": pages})

    def finish_at_intake(self, job_id: str, state: str, reasons: list[str]) -> None:
        if state not in FINAL_STATES:
            raise ValueError(state)
        with self.engine.begin() as c:
            c.execute(
                text(
                    "UPDATE jobs SET state = :st, reasons = :r WHERE id = :j AND state IN ('received', 'extracted', 'masked')"
                ),
                {"st": state, "r": reasons, "j": job_id},
            )

    def _advance(self, job_id: str, frm: str, to: str, values: dict[str, Any]) -> None:
        sets = ", ".join(f"{k} = :{k}" for k in values)
        with self.engine.begin() as c:
            n = c.execute(
                text(f"UPDATE jobs SET state = :to, {sets} WHERE id = :j AND state = :frm"),  # noqa: S608  # keys are fixed above
                {"to": to, "frm": frm, "j": job_id, **values},
            ).rowcount
        if n != 1:
            raise ValueError(f"job {job_id} is not in state {frm}")

    # ------------------------------------------------------------------ workers

    def claim(self, worker: str) -> Job | None:
        while True:
            with self.engine.begin() as c:
                row = c.execute(
                    text(
                        "SELECT id, attempts, max_attempts FROM jobs "
                        "WHERE (state = 'masked' AND next_attempt_at <= now()) "
                        "   OR (state = 'processing' AND lease_until < now()) "
                        "ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED"
                    )
                ).first()
                if row is None:
                    return None
                if row.attempts >= row.max_attempts:
                    c.execute(
                        text(
                            "UPDATE jobs SET state = 'failed', lease_owner = NULL, lease_until = NULL, "
                            "last_error = :e WHERE id = :j"
                        ),
                        {
                            "j": row.id,
                            "e": f"dead letter: {row.attempts} attempts used (lease expired)",
                        },
                    )
                    continue
                got = c.execute(
                    text(_CLAIM),
                    {"w": worker, "lease": self.lease_seconds, "j": row.id},
                ).one()
                return _job(got)

    def complete(
        self,
        job_id: str,
        worker: str,
        state: str,
        *,
        reasons: list[str] | None = None,
        bill_id: int | None = None,
        approval_id: str | None = None,
        result: dict[str, Any] | None = None,
    ) -> bool:
        """Record the outcome. False if this worker no longer holds the lease."""
        if state not in FINAL_STATES:
            raise ValueError(f"not a final state: {state}")
        with self.engine.begin() as c:
            n = c.execute(
                text(
                    "UPDATE jobs SET state = :st, reasons = :r, bill_id = :b, approval_id = :a, "
                    "result = CAST(:res AS jsonb), lease_owner = NULL, lease_until = NULL "
                    "WHERE id = :j AND state = 'processing' AND lease_owner = :w"
                ),
                {
                    "st": state,
                    "r": reasons or [],
                    "b": bill_id,
                    "a": approval_id,
                    "res": json.dumps(result) if result is not None else None,
                    "j": job_id,
                    "w": worker,
                },
            ).rowcount
        return n == 1

    def retry_later(self, job_id: str, worker: str, error: str) -> bool:
        """Give the job back with exponential backoff, or dead-letter it after max_attempts."""
        with self.engine.begin() as c:
            n = c.execute(
                text(
                    "UPDATE jobs SET "
                    "  state = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'masked' END, "
                    "  last_error = CASE WHEN attempts >= max_attempts "
                    "    THEN left('dead letter: ' || attempts || ' attempts used; last error: ' || :e, 500) "
                    "    ELSE left(:e, 500) END, "
                    "  next_attempt_at = now() + make_interval(secs => least(:cap, :base * power(2, attempts - 1))), "
                    "  lease_owner = NULL, lease_until = NULL "
                    "WHERE id = :j AND state = 'processing' AND lease_owner = :w"
                ),
                {
                    "e": error,
                    "cap": self.backoff_cap,
                    "base": self.backoff_base,
                    "j": job_id,
                    "w": worker,
                },
            ).rowcount
        return n == 1

    def defer(self, job_id: str, worker: str, seconds: int, reason: str) -> bool:
        """Back-pressure (rate limit, kill switch): try again later WITHOUT using an attempt.

        Capped by max_defers, so a job can never be deferred forever.
        """
        with self.engine.begin() as c:
            n = c.execute(
                text(
                    "UPDATE jobs SET "
                    "  defers = defers + 1, attempts = greatest(attempts - 1, 0), "
                    "  state = CASE WHEN defers + 1 >= :maxd THEN 'failed' ELSE 'masked' END, "
                    "  last_error = CASE WHEN defers + 1 >= :maxd "
                    "    THEN left('dead letter: deferred ' || (defers + 1) || ' times; last: ' || :e, 500) "
                    "    ELSE left('deferred: ' || :e, 500) END, "
                    "  next_attempt_at = now() + make_interval(secs => :s), lease_owner = NULL, lease_until = NULL "
                    "WHERE id = :j AND state = 'processing' AND lease_owner = :w"
                ),
                {
                    "maxd": self.max_defers,
                    "e": reason,
                    "s": max(1, seconds),
                    "j": job_id,
                    "w": worker,
                },
            ).rowcount
        return n == 1

    def get(self, job_id: str) -> Job:
        with self.engine.connect() as c:
            return _job(c.execute(text(_SELECT_ONE), {"j": job_id}).one())
