"""Gateway database fixtures (plus the ledger fixtures, for end-to-end tests)."""

from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Engine, create_engine, text

from services.gateway import bootstrap
from services.gateway.migrate import upgrade
from tests.integration.conftest import Pg

# Re-export ledger fixtures so end-to-end tests here can use the real ledger.
from tests.integration.ledger.conftest import (  # noqa: F401
    app_engine,
    clean_bills,
    client,
    owner_engine,
    urls,
)

OWNER_PW = "gw-owner-pw"
APP_PW = "gw-app-pw"
OPERATOR_PW = "gw-operator-pw"


@dataclass(frozen=True)
class GwUrls:
    owner: str
    app: str
    operator: str


@pytest.fixture(scope="session")
def gw_urls(pg: Pg) -> GwUrls:
    bootstrap.run(
        pg.superuser, owner_password=OWNER_PW, app_password=APP_PW, operator_password=OPERATOR_PW
    )
    u = GwUrls(
        owner=pg.url("gateway_owner", OWNER_PW, "gateway"),
        app=pg.url("gateway_app", APP_PW, "gateway"),
        operator=pg.url("gateway_operator", OPERATOR_PW, "gateway"),
    )
    upgrade(u.owner)
    return u


def _engine(url: str) -> Iterator[Engine]:
    eng = create_engine(url)
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def gw_owner(gw_urls: GwUrls) -> Iterator[Engine]:
    yield from _engine(gw_urls.owner)


@pytest.fixture(scope="session")
def gw_app(gw_urls: GwUrls) -> Iterator[Engine]:
    yield from _engine(gw_urls.app)


@pytest.fixture(scope="session")
def gw_operator(gw_urls: GwUrls) -> Iterator[Engine]:
    yield from _engine(gw_urls.operator)


@pytest.fixture(autouse=True)
def clean_gateway(request: pytest.FixtureRequest) -> None:
    """Empty gateway tables before each test. The owner must lift the no-change triggers to do it."""
    if not request.node.get_closest_marker("integration"):
        return
    eng: Engine = request.getfixturevalue("gw_owner")
    with eng.begin() as c:
        c.execute(text("ALTER TABLE audit_events DISABLE TRIGGER USER"))
        c.execute(text("TRUNCATE audit_events, kill_switch_events, approvals RESTART IDENTITY"))
        c.execute(text("ALTER TABLE audit_events ENABLE TRIGGER USER"))
