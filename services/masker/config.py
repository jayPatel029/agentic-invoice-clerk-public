"""Vault database connection settings.

vault_writer: intake (encrypts and inserts). vault_reader: gateway (selects and decrypts).
The agent has no login and no network route to the database.
"""

import os
from pathlib import Path

from sqlalchemy import URL

VAULT_DB = "vault"
KEY_FILE = Path(os.environ.get("VAULT_KEY_FILE", "/run/secrets/vault_key"))


def pg_url(user: str, password: str, database: str = VAULT_DB) -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=os.environ.get("VAULT_DB_HOST", "postgres"),
        port=int(os.environ.get("VAULT_DB_PORT", "5432")),
        database=database,
    )


def owner_url() -> URL:
    return pg_url("vault_owner", os.environ["VAULT_OWNER_PASSWORD"])


def writer_url() -> URL:
    return pg_url("vault_writer", os.environ["VAULT_WRITER_PASSWORD"])


def reader_url() -> URL:
    return pg_url("vault_reader", os.environ["VAULT_READER_PASSWORD"])
