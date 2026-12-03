"""Run Alembic migrations programmatically (as gateway_owner)."""

import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import URL

HERE = Path(__file__).resolve().parent


def _config(url: str | URL) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(HERE / "migrations"))
    cfg.attributes["url"] = url
    return cfg


def upgrade(url: str | URL, revision: str = "head") -> None:
    command.upgrade(_config(url), revision)


def downgrade(url: str | URL, revision: str) -> None:
    command.downgrade(_config(url), revision)


if __name__ == "__main__":
    from services.gateway.config import owner_url

    action = sys.argv[1] if len(sys.argv) > 1 else "upgrade"
    if action == "upgrade":
        upgrade(owner_url())
    elif action == "downgrade":
        downgrade(owner_url(), sys.argv[2])
    else:
        raise SystemExit("usage: python -m services.gateway.migrate [upgrade | downgrade <rev>]")
