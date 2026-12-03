"""Create the jobs database and roles. Runs as a superuser. Idempotent.

jobs_owner  owns tables; runs migrations; not used at runtime
jobs_app    intake and dispatcher (both trusted, backend side): insert and advance jobs

The agent container never gets a jobs login: it has no route to the database at all.
"""

import psycopg
from sqlalchemy import URL

from services.jobs.config import JOBS_DB
from shared.pgadmin import SAFE, conninfo, ensure_database, ensure_role, lock_down_public_schema


def run(
    superuser_url: str | URL, *, owner_password: str, app_password: str, console_password: str
) -> None:
    with psycopg.connect(conninfo(superuser_url), autocommit=True) as c:
        ensure_role(c, "jobs_owner", f"LOGIN INHERIT {SAFE}", owner_password)
        ensure_role(c, "jobs_app", f"LOGIN NOINHERIT {SAFE}", app_password)
        # jobs_console: the approval console reads jobs, never writes (D-066).
        ensure_role(c, "jobs_console", f"LOGIN NOINHERIT {SAFE}", console_password)
        ensure_database(c, JOBS_DB, "jobs_owner", ["jobs_app", "jobs_console"])
    lock_down_public_schema(superuser_url, JOBS_DB, "jobs_owner")
