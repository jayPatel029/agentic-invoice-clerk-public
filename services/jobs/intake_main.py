"""Intake service loop: scan the inbox every few seconds.

python -m services.jobs.intake_main
"""

import logging
import os
import time
from pathlib import Path

from sqlalchemy import create_engine

from services.jobs.config import app_url
from services.jobs.intake import Intake
from services.jobs.queue import Queue
from services.masker.config import KEY_FILE, writer_url
from services.masker.step import MaskingStep
from services.masker.vault import VaultCipher, VaultWriter, load_key
from shared.heartbeat import beat
from shared.logs import setup_logging


def main() -> None:
    setup_logging("intake")
    log = logging.getLogger("intake")
    # No key, no intake: fail closed rather than queue unmasked text.
    vault = VaultWriter(
        create_engine(writer_url(), pool_pre_ping=True), VaultCipher(load_key(KEY_FILE))
    )
    intake = Intake(
        Queue(create_engine(app_url(), pool_pre_ping=True)),
        Path(os.environ.get("INBOX_DIR", "/inbox")),
        protect=MaskingStep(vault),
    )
    log.info("masking active: values go to the vault, only masked text is queued")
    while True:
        try:
            intake.scan_once()
            beat()  # only after a good scan: a failing scan turns the container unhealthy
        except Exception as e:  # keep scanning; the file stays in the inbox for the next round
            log.error("intake_scan_failed error=%s", type(e).__name__)
        time.sleep(float(os.environ.get("INBOX_POLL_SECONDS", "2")))


if __name__ == "__main__":
    main()
