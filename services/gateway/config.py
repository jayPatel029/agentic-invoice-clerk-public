"""Gateway connection settings from environment variables."""

import os

from sqlalchemy import URL

GATEWAY_DB = "gateway"


def pg_url(user: str, password: str, database: str = GATEWAY_DB) -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=os.environ.get("GATEWAY_DB_HOST", "postgres"),
        port=int(os.environ.get("GATEWAY_DB_PORT", "5432")),
        database=database,
    )


def app_url() -> URL:
    return pg_url("gateway_app", os.environ["GATEWAY_APP_PASSWORD"])


def owner_url() -> URL:
    return pg_url("gateway_owner", os.environ["GATEWAY_OWNER_PASSWORD"])


def operator_url() -> URL:
    return pg_url("gateway_operator", os.environ["GATEWAY_OPERATOR_PASSWORD"])
