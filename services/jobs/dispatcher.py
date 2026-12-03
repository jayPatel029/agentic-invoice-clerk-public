"""Dispatcher: the trusted loop that moves jobs from the queue to the agent and back.

It owns the jobs database; the agent container has no database route. For each
claimed job it POSTs {job_id, source_sha256, text} to the agent and records the
answer. The agent's answer is validated strictly (it is untrusted): it can only
pick one of the known outcomes. Anything else, a timeout, or a crash = retry with
backoff, up to max_attempts, then dead letter.

  python -m services.jobs.dispatcher
"""

import logging
import os
import socket
import time
from collections.abc import Callable

from pydantic import ValidationError

from services.agent.contract import RunRequest, RunResult
from services.jobs.queue import Queue
from shared.heartbeat import beat
from shared.logs import setup_logging

log = logging.getLogger("dispatcher")

RunAgent = Callable[[RunRequest], RunResult]


class Dispatcher:
    def __init__(
        self,
        queue: Queue,
        run_agent: RunAgent,
        name: str | None = None,
        agent_ready: Callable[[], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.queue = queue
        self.run_agent = run_agent
        self.name = name or f"dispatcher-{socket.gethostname()}-{os.getpid()}"
        self.agent_ready = agent_ready
        self._agent_down = False
        self.clock = clock
        self._paused_until = 0.0  # back-pressure: no claims until then

    def run_once(self) -> bool:
        """Handle one job. False when nothing was ready (or the agent is down)."""
        # Back-pressure (all providers busy, gateway rate limit): wait for the whole queue,
        # so one busy period defers one job, not every job in turn.
        if self.clock() < self._paused_until:
            return False
        # Do not claim while the agent is down: an outage must not use up job attempts.
        if self.agent_ready is not None and not self.agent_ready():
            if not self._agent_down:
                log.warning("agent_unavailable: not claiming jobs until it is healthy")
            self._agent_down = True
            return False
        if self._agent_down:
            log.info("agent_available again")
            self._agent_down = False
        job = self.queue.claim(self.name)
        if job is None:
            return False
        req = RunRequest(
            job_id=job.id,
            source_sha256=job.source_sha256,
            text=job.masked_text or "",
            attempt=job.attempts + job.defers,
        )
        try:
            result = self.run_agent(req)
        except (ValidationError, OSError, TimeoutError, ValueError) as e:
            log.warning(
                "agent_call_failed job=%s attempt=%d error=%s",
                job.id,
                job.attempts,
                type(e).__name__,
            )
            self.queue.retry_later(job.id, self.name, f"agent call failed: {type(e).__name__}")
            return True
        if result.outcome == "defer":
            seconds = result.retry_after_seconds or 60
            log.info(
                "agent_defer job=%s seconds=%d detail=%s", job.id, seconds, result.detail[:100]
            )
            self.queue.defer(job.id, self.name, seconds, result.detail or "back-pressure")
            self._paused_until = self.clock() + seconds
            return True
        if result.outcome == "retry":
            log.info(
                "agent_retry job=%s attempt=%d detail=%s", job.id, job.attempts, result.detail[:100]
            )
            self.queue.retry_later(
                job.id, self.name, f"agent asked to retry: {result.detail}"[:500]
            )
            return True
        ok = self.queue.complete(
            job.id,
            self.name,
            result.outcome,
            reasons=result.reasons,
            bill_id=result.bill_id,
            approval_id=result.approval_id,
            result={
                "usage": result.usage.model_dump(),
                "detail": result.detail,
                "extracted_by": result.extracted_by,
                "model_calls": [c.model_dump() for c in result.model_calls],
            },
        )
        for c in result.model_calls:
            log.info(
                "model_call job=%s provider=%s model=%s result=%s in=%d out=%d ms=%d fallback=%s",
                job.id,
                c.provider,
                c.model,
                c.result,
                c.input_tokens,
                c.output_tokens,
                c.latency_ms,
                c.fallback_reason or "-",
            )
        log.info(
            "job_finished job=%s outcome=%s by=%s recorded=%s",
            job.id,
            result.outcome,
            result.extracted_by,
            ok,
        )
        return True


def http_agent(url: str, token: str, timeout: float) -> RunAgent:
    import httpx

    http = httpx.Client(timeout=timeout)

    def run(req: RunRequest) -> RunResult:
        try:
            r = http.post(url, json=req.model_dump(), headers={"Authorization": f"Bearer {token}"})
        except httpx.HTTPError as e:
            raise OSError(type(e).__name__) from e
        if r.status_code != 200:
            raise OSError(f"agent http {r.status_code}")
        return RunResult.model_validate_json(r.content)

    return run


def http_agent_ready(health_url: str) -> Callable[[], bool]:
    import httpx

    http = httpx.Client(timeout=2.0)

    def ready() -> bool:
        try:
            return http.get(health_url).status_code == 200
        except httpx.HTTPError:
            return False

    return ready


def main() -> None:
    from sqlalchemy import create_engine

    from services.jobs.config import app_url

    setup_logging("dispatcher")
    lease = int(os.environ.get("JOBS_LEASE_SECONDS", "120"))
    agent_timeout = float(os.environ.get("AGENT_TIMEOUT_SECONDS", "100"))
    if agent_timeout >= lease:
        raise SystemExit("AGENT_TIMEOUT_SECONDS must be shorter than JOBS_LEASE_SECONDS")
    queue = Queue(create_engine(app_url(), pool_pre_ping=True), lease_seconds=lease)
    d = Dispatcher(
        queue,
        agent_ready=http_agent_ready(os.environ.get("AGENT_HEALTH_URL", "http://agent:8000/ready")),
        run_agent=http_agent(
            os.environ.get("AGENT_URL", "http://agent:8000/run"),
            os.environ["AGENT_RUN_TOKEN"],
            agent_timeout,
        ),
    )
    log.info("dispatcher_started name=%s", d.name)
    while True:
        worked = d.run_once()
        beat()
        if not worked:
            time.sleep(1.0)


if __name__ == "__main__":
    main()
