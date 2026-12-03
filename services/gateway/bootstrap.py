"""Create the gateway database and roles. Runs as a superuser. Idempotent.

gateway_owner     owns tables; runs migrations; not used at runtime
gateway_app       the running gateway: append audit events, engage (never release)
                  the kill switch, create approvals and mark approved ones used
gateway_operator  humans via CLI / console: read audit, release kill switch,
                  approve or reject
"""

import psycopg
from sqlalchemy import URL

from services.gateway.config import GATEWAY_DB
from shared.pgadmin import SAFE, conninfo, ensure_database, ensure_role, lock_down_public_schema


def run(
    superuser_url: str | URL, *, owner_password: str, app_password: str, operator_password: str
) -> None:
    with psycopg.connect(conninfo(superuser_url), autocommit=True) as c:
        ensure_role(c, "gateway_owner", f"LOGIN INHERIT {SAFE}", owner_password)
        ensure_role(c, "gateway_app", f"LOGIN NOINHERIT {SAFE}", app_password)
        ensure_role(c, "gateway_operator", f"LOGIN NOINHERIT {SAFE}", operator_password)
        ensure_database(c, GATEWAY_DB, "gateway_owner", ["gateway_app", "gateway_operator"])
    lock_down_public_schema(superuser_url, GATEWAY_DB, "gateway_owner")
