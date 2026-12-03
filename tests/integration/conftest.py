"""One throwaway Postgres container for the whole integration test session."""

from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Engine, create_engine
from testcontainers.community.postgres import PostgresContainer

from services.masker import bootstrap as vault_bootstrap
from services.masker.migrate import upgrade as vault_upgrade


@dataclass(frozen=True)
class Pg:
    host: str
    port: int
    user: str
    password: str

    def url(self, user: str, password: str, db: str) -> str:
        return f"postgresql+psycopg://{user}:{password}@{self.host}:{self.port}/{db}"

    @property
    def superuser(self) -> str:
        return self.url(self.user, self.password, "postgres")


@pytest.fixture(scope="session")
def pg() -> Iterator[Pg]:
    with PostgresContainer("postgres:18-alpine", driver="psycopg") as c:
        yield Pg(c.get_container_host_ip(), int(c.get_exposed_port(5432)), c.username, c.password)


# ------------------------------------------------------------------ vault (M5)

OWNER_PW = "vault-owner-pw"
WRITER_PW = "vault-writer-pw"
READER_PW = "vault-reader-pw"
KEY = bytes(range(32))  # test key; production key comes from /run/secrets/vault_key


@pytest.fixture(scope="session")
def vault_urls(pg: Pg) -> dict[str, str]:
    vault_bootstrap.run(
        pg.superuser, owner_password=OWNER_PW, writer_password=WRITER_PW, reader_password=READER_PW
    )
    owner = pg.url("vault_owner", OWNER_PW, "vault")
    vault_upgrade(owner)
    return {
        "owner": owner,
        "writer": pg.url("vault_writer", WRITER_PW, "vault"),
        "reader": pg.url("vault_reader", READER_PW, "vault"),
    }


def _engine(url: str) -> Iterator[Engine]:
    eng = create_engine(url)
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def vault_owner(vault_urls: dict[str, str]) -> Iterator[Engine]:
    yield from _engine(vault_urls["owner"])


@pytest.fixture(scope="session")
def vault_writer(vault_urls: dict[str, str]) -> Iterator[Engine]:
    yield from _engine(vault_urls["writer"])


@pytest.fixture(scope="session")
def vault_reader(vault_urls: dict[str, str]) -> Iterator[Engine]:
    yield from _engine(vault_urls["reader"])
