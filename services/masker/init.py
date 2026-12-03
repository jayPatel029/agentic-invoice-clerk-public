"""One-shot: create vault roles and database, then migrate."""

import logging
import os

from services.ledger.config import superuser_url
from services.masker import bootstrap
from services.masker.config import owner_url
from services.masker.migrate import upgrade


def main() -> None:
    log = logging.getLogger("vault.init")
    bootstrap.run(
        superuser_url(),
        owner_password=os.environ["VAULT_OWNER_PASSWORD"],
        writer_password=os.environ["VAULT_WRITER_PASSWORD"],
        reader_password=os.environ["VAULT_READER_PASSWORD"],
    )
    log.info("vault bootstrap done")
    upgrade(owner_url())
    log.info("vault migrations done")
