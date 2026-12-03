"""Create the ledger database and Postgres roles. Runs as a superuser. Idempotent.

Roles:
  ledger_owner   LOGIN. Owns the database and tables. Runs migrations and seed.
  ledger_app     LOGIN, NOINHERIT. Used by the running service. May SET ROLE to
                 the three business roles below, but inherits none of their rights.
  agent_limited, approver, finance_admin
                 NOLOGIN. Hold the table grants (set in the migration).
"""

import psycopg
from psycopg import sql
from sqlalchemy import URL

from services.ledger.auth import Role
from services.ledger.config import LEDGER_DB
from shared.pgadmin import SAFE, conninfo, ensure_database, ensure_role, lock_down_public_schema


def run(superuser_url: str | URL, *, owner_password: str, app_password: str) -> None:
    with psycopg.connect(conninfo(superuser_url), autocommit=True) as c:
        ensure_role(c, "ledger_owner", f"LOGIN INHERIT {SAFE}", owner_password)
        ensure_role(c, "ledger_app", f"LOGIN NOINHERIT {SAFE}", app_password)
        for role in Role:
            ensure_role(c, role.value, f"NOLOGIN NOINHERIT {SAFE}")
            # PG16+: SET TRUE lets ledger_app switch to the role; INHERIT FALSE means
            # it gets no rights from the role unless it switches explicitly.
            c.execute(
                sql.SQL("GRANT {} TO ledger_app WITH INHERIT FALSE, SET TRUE, ADMIN FALSE").format(
                    sql.Identifier(role.value)
                )
            )
        ensure_database(c, LEDGER_DB, "ledger_owner", ["ledger_app"])
    lock_down_public_schema(superuser_url, LEDGER_DB, "ledger_owner")
