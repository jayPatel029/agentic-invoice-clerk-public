"""One-shot setup: bootstrap roles and database, migrate, seed. Used by `ledger-init`."""

import logging
import os

from services.ledger import bootstrap, seed
from services.ledger.config import owner_url, superuser_url
from services.ledger.migrate import upgrade
from shared.logs import setup_logging


def main() -> None:
    log = logging.getLogger("ledger.init")
    bootstrap.run(
        superuser_url(),
        owner_password=os.environ["LEDGER_OWNER_PASSWORD"],
        app_password=os.environ["LEDGER_APP_PASSWORD"],
    )
    log.info("bootstrap done")
    upgrade(owner_url())
    log.info("migrations done")
    seed.run(owner_url(), tokens=seed.tokens_from_env())
    log.info("seed done")


if __name__ == "__main__":
    setup_logging("ledger-init")
    main()
