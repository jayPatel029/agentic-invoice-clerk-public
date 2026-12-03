"""One-shot: create gateway roles and database, then migrate."""

import logging
import os

from services.gateway import bootstrap
from services.gateway.config import owner_url
from services.gateway.migrate import upgrade
from services.ledger.config import superuser_url


def main() -> None:
    log = logging.getLogger("gateway.init")
    bootstrap.run(
        superuser_url(),
        owner_password=os.environ["GATEWAY_OWNER_PASSWORD"],
        app_password=os.environ["GATEWAY_APP_PASSWORD"],
        operator_password=os.environ["GATEWAY_OPERATOR_PASSWORD"],
    )
    log.info("gateway bootstrap done")
    upgrade(owner_url())
    log.info("gateway migrations done")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
