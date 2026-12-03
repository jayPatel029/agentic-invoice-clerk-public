"""Superuser helpers to create roles and databases idempotently. Used by the init jobs."""

import psycopg
from psycopg import sql
from sqlalchemy import URL, make_url

SAFE = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"


def conninfo(url: str | URL, database: str | None = None) -> str:
    u = make_url(url) if isinstance(url, str) else url
    if database:
        u = u.set(database=database)
    return u.set(drivername="postgresql").render_as_string(hide_password=False)


def role_exists(c: psycopg.Connection, name: str) -> bool:
    return c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (name,)).fetchone() is not None


def ensure_role(
    c: psycopg.Connection, name: str, options: str, password: str | None = None
) -> None:
    verb = "ALTER" if role_exists(c, name) else "CREATE"
    q = sql.SQL("{} ROLE {} " + options).format(sql.SQL(verb), sql.Identifier(name))
    if password is not None:
        q = q + sql.SQL(" PASSWORD {}").format(sql.Literal(password))
    c.execute(q)


def ensure_database(c: psycopg.Connection, name: str, owner: str, connect: list[str]) -> None:
    if c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone() is None:
        c.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(name), sql.Identifier(owner)
            )
        )
    c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    for role in connect:
        c.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(name), sql.Identifier(role)
            )
        )


def lock_down_public_schema(superuser_url: str | URL, database: str, owner: str) -> None:
    with psycopg.connect(conninfo(superuser_url, database), autocommit=True) as c:
        c.execute(sql.SQL("ALTER SCHEMA public OWNER TO {}").format(sql.Identifier(owner)))
        c.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
