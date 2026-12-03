"""Fixtures: one throwaway Postgres container per test session, bootstrapped and migrated."""

from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text

from services.ledger import bootstrap, seed
from services.ledger.api import create_app
from services.ledger.migrate import upgrade
from tests.integration.conftest import Pg

OWNER_PW = "test-owner-pw"
APP_PW = "test-app-pw"
TOKENS = {
    "agent_limited": "test-token-agent",
    "approver": "test-token-approver",
    "finance_admin": "test-token-finance",
}


@dataclass(frozen=True)
class Urls:
    superuser: str
    owner: str
    app: str


@pytest.fixture(scope="session")
def urls(pg: Pg) -> Urls:
    bootstrap.run(pg.superuser, owner_password=OWNER_PW, app_password=APP_PW)
    urls = Urls(
        superuser=pg.superuser,
        owner=pg.url("ledger_owner", OWNER_PW, "ledger"),
        app=pg.url("ledger_app", APP_PW, "ledger"),
    )
    upgrade(urls.owner)
    seed.run(urls.owner, tokens=TOKENS)
    return urls


@pytest.fixture(scope="session")
def owner_engine(urls: Urls) -> Iterator[Engine]:
    eng = create_engine(urls.owner)
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def app_engine(urls: Urls) -> Iterator[Engine]:
    eng = create_engine(urls.app)
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def clean_bills(request: pytest.FixtureRequest) -> None:
    """Empty the bill tables before each integration test (seeded reference data stays)."""
    if not request.node.get_closest_marker("integration"):
        return
    eng: Engine = request.getfixturevalue("owner_engine")
    with eng.begin() as c:
        c.execute(text("TRUNCATE payments, bill_flags, bill_lines, bills RESTART IDENTITY CASCADE"))


@pytest.fixture(scope="session")
def client(urls: Urls) -> Iterator[TestClient]:
    with TestClient(create_app(urls.app)) as c:
        yield c


def auth(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKENS[role]}"}
