"""One-shot: create jobs roles and database, then migrate."""

import logging
import os

from services.jobs import bootstrap
from services.jobs.config import owner_url
from services.jobs.migrate import upgrade
from services.ledger.config import superuser_url


def main() -> None:
    log = logging.getLogger("jobs.init")
    bootstrap.run(
        superuser_url(),
        owner_password=os.environ["JOBS_OWNER_PASSWORD"],
        app_password=os.environ["JOBS_APP_PASSWORD"],
        console_password=os.environ["JOBS_CONSOLE_PASSWORD"],
    )
    log.info("jobs bootstrap done")
    upgrade(owner_url())
    log.info("jobs migrations done")
