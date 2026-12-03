"""Intake: inbox file -> checks -> text extraction -> (masking) -> queued job.

Trusted service on the backend side. Every file gets a job (rejections included,
so a human can see them). Outcomes at intake:
  - wrong type, too large, too many pages, encrypted, parser crash/timeout -> quarantined
  - no text layer (a scan; OCR is deferred)                               -> needs_review
  - otherwise                                                              -> masked (ready)

Masking (M5): `protect(job_id, raw_text)` replaces sensitive values with tokens, stores
the real values encrypted in the vault, and returns the masked text. Only the masked
text is written to the jobs database; the raw text stays in this process's memory.

Crash safety: the job is keyed by the file hash. If intake dies (or the vault is down)
after creating the job but before finishing, the file stays in the inbox and the next
scan finds the same hash and resumes. Vault writes for the same job are idempotent.
"""

import hashlib
import logging
import os
import re
from collections.abc import Callable
from pathlib import Path

from services.jobs.extract import Extracted, ExtractionError, extract
from services.jobs.queue import Queue

log = logging.getLogger("intake")

MAX_BYTES = 5 * 1024 * 1024
MIN_TEXT_CHARS = 40  # below this a page is treated as a scan
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


# (job_id, raw text) -> masked text. Must store the values before returning.
Protect = Callable[[str, str], str]


class Intake:
    def __init__(
        self,
        queue: Queue,
        inbox: Path,
        *,
        protect: Protect,
        extractor: Callable[[Path], Extracted] = extract,
    ) -> None:
        self.queue = queue
        self.inbox = inbox
        self.protect = protect
        self.extractor = extractor
        for sub in ("processed", "rejected"):
            (inbox / sub).mkdir(exist_ok=True)

    def scan_once(self) -> int:
        """Process every complete file in the inbox. Returns how many were handled."""
        handled = 0
        for path in sorted(self.inbox.iterdir(), key=lambda p: p.name):
            if (
                path.name.startswith(".")
                or path.name.endswith(".part")
                or not path.is_file()
                or path.is_symlink()
            ):
                continue
            self.handle(path)
            handled += 1
        return handled

    def handle(self, path: Path) -> str:
        size = path.stat().st_size
        digest = _sha256(path)
        job_id, created = self.queue.enqueue(
            digest, SAFE_NAME.sub("_", path.name)[:255], size_bytes=size
        )
        if not created and self.queue.get(job_id).state != "received":
            log.info("intake_duplicate_file job=%s", job_id)  # same file again: already handled
            self._move(path, "processed", digest)
            return job_id

        reason = self._precheck(path, size)
        if reason:
            return self._reject(path, job_id, digest, "quarantined", reason)
        try:
            ex = self.extractor(path)
        except ExtractionError as e:
            return self._reject(path, job_id, digest, "quarantined", e.reason)
        if len(ex.text.strip()) < MIN_TEXT_CHARS:
            return self._reject(path, job_id, digest, "needs_review", "no_text_layer")
        masked = self.protect(job_id, ex.text)  # raises if the vault is down: file stays
        self.queue.mark_masked(job_id, masked, pages=ex.pages)
        log.info("intake_queued job=%s pages=%d chars=%d", job_id, ex.pages, len(ex.text))
        self._move(path, "processed", digest)
        return job_id

    @staticmethod
    def _precheck(path: Path, size: int) -> str | None:
        if size > MAX_BYTES:
            return "file_too_large"
        if path.suffix.lower() != ".pdf":
            return "not_pdf"
        with path.open("rb") as f:
            if f.read(5) != b"%PDF-":
                return "not_pdf"
        return None

    def _reject(self, path: Path, job_id: str, digest: str, state: str, reason: str) -> str:
        log.warning("intake_rejected job=%s state=%s reason=%s", job_id, state, reason)
        self.queue.finish_at_intake(job_id, state, [reason])
        self._move(path, "rejected", digest)
        return job_id

    def _move(self, path: Path, where: str, digest: str) -> None:
        os.replace(path, self.inbox / where / f"{digest}{path.suffix.lower()[:8]}")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()
