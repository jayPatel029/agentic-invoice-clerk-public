"""Vault database fixtures (shared Postgres test container)."""

import pytest
from sqlalchemy import Engine, text

from tests.integration.conftest import KEY as KEY  # re-export for the vault tests


@pytest.fixture(autouse=True)
def clean_vault(vault_owner: Engine) -> None:
    with vault_owner.begin() as c:
        c.execute(text("TRUNCATE vault_entries"))
