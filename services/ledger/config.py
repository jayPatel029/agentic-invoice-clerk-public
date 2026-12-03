"""Connection settings from environment variables. Passwords never appear in logs."""

import os

from sqlalchemy import URL

LEDGER_DB = "ledger"


def pg_url(
    user: str, password: str, database: str, host: str | None = None, port: int | None = None
) -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=host or os.environ.get("LEDGER_DB_HOST", "postgres"),
        port=port or int(os.environ.get("LEDGER_DB_PORT", "5432")),
        database=database,
    )


def app_url() -> URL:
    return pg_url("ledger_app", os.environ["LEDGER_APP_PASSWORD"], LEDGER_DB)


def owner_url() -> URL:
    return pg_url("ledger_owner", os.environ["LEDGER_OWNER_PASSWORD"], LEDGER_DB)


def superuser_url() -> URL:
    return pg_url(os.environ["POSTGRES_USER"], os.environ["POSTGRES_PASSWORD"], "postgres")
