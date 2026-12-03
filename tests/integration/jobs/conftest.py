"""Jobs database fixtures (shared Postgres test container)."""

from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, text

from services.jobs import bootstrap
from services.jobs.migrate import upgrade
from tests.integration.conftest import Pg

OWNER_PW = "jobs-owner-pw"
APP_PW = "jobs-app-pw"
CONSOLE_PW = "jobs-console-pw"


@pytest.fixture(scope="session")
def jobs_urls(pg: Pg) -> tuple[str, str]:
    bootstrap.run(
        pg.superuser, owner_password=OWNER_PW, app_password=APP_PW, console_password=CONSOLE_PW
    )
    owner = pg.url("jobs_owner", OWNER_PW, "jobs")
    upgrade(owner)
    return owner, pg.url("jobs_app", APP_PW, "jobs")


@pytest.fixture(scope="session")
def jobs_owner(jobs_urls: tuple[str, str]) -> Iterator[Engine]:
    eng = create_engine(jobs_urls[0])
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def jobs_app(jobs_urls: tuple[str, str]) -> Iterator[Engine]:
    eng = create_engine(jobs_urls[1])
    yield eng
    eng.dispose()


@pytest.fixture(autouse=True)
def clean_jobs(request: pytest.FixtureRequest) -> None:
    if not request.node.get_closest_marker("integration"):
        return
    if "jobs_owner" not in request.fixturenames and "jobs_app" not in request.fixturenames:
        return
    with request.getfixturevalue("jobs_owner").begin() as c:
        c.execute(text("TRUNCATE job_events, jobs"))
