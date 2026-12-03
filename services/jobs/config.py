"""Jobs database connection settings (intake and dispatcher write; the console reads)."""

import os

from sqlalchemy import URL

JOBS_DB = "jobs"


def pg_url(user: str, password: str, database: str = JOBS_DB) -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=os.environ.get("JOBS_DB_HOST", "postgres"),
        port=int(os.environ.get("JOBS_DB_PORT", "5432")),
        database=database,
    )


def app_url() -> URL:
    return pg_url("jobs_app", os.environ["JOBS_APP_PASSWORD"])


def console_url() -> URL:
    return pg_url("jobs_console", os.environ["JOBS_CONSOLE_PASSWORD"])


def owner_url() -> URL:
    return pg_url("jobs_owner", os.environ["JOBS_OWNER_PASSWORD"])
