"""Create the vault database and roles. Runs as a superuser. Idempotent.

vault_owner   owns the table; runs migrations; not used at runtime
vault_writer  intake: INSERT only (cannot read the vault back, cannot change or delete)
vault_reader  gateway: SELECT only
"""

import psycopg
from sqlalchemy import URL

from services.masker.config import VAULT_DB
from shared.pgadmin import SAFE, conninfo, ensure_database, ensure_role, lock_down_public_schema


def run(
    superuser_url: str | URL, *, owner_password: str, writer_password: str, reader_password: str
) -> None:
    with psycopg.connect(conninfo(superuser_url), autocommit=True) as c:
        ensure_role(c, "vault_owner", f"LOGIN INHERIT {SAFE}", owner_password)
        ensure_role(c, "vault_writer", f"LOGIN NOINHERIT {SAFE}", writer_password)
        ensure_role(c, "vault_reader", f"LOGIN NOINHERIT {SAFE}", reader_password)
        ensure_database(c, VAULT_DB, "vault_owner", ["vault_writer", "vault_reader"])
    lock_down_public_schema(superuser_url, VAULT_DB, "vault_owner")
