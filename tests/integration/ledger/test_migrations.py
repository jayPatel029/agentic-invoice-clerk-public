"""Migrations run on a clean database, reverse cleanly, and use NUMERIC for money."""

import pytest
from sqlalchemy import Engine, text

from services.ledger.migrate import downgrade, upgrade
from tests.integration.ledger.conftest import Urls

pytestmark = pytest.mark.integration

MONEY_COLUMNS = {
    ("purchase_orders", "total"),
    ("bills", "subtotal"),
    ("bills", "tax"),
    ("bills", "total"),
    ("bill_lines", "quantity"),
    ("bill_lines", "unit_price"),
    ("bill_lines", "amount"),
    ("payments", "amount"),
}


def test_no_float_columns_and_money_is_numeric(owner_engine: Engine) -> None:
    with owner_engine.connect() as c:
        rows = c.execute(
            text(
                "SELECT table_name, column_name, data_type FROM information_schema.columns "
                "WHERE table_schema = 'public'"
            )
        ).all()
    types = {(r.table_name, r.column_name): r.data_type for r in rows}
    assert not [k for k, v in types.items() if v in ("real", "double precision")]
    for col in MONEY_COLUMNS:
        assert types[col] == "numeric", col


def test_downgrade_then_upgrade_on_clean_schema(urls: Urls, owner_engine: Engine) -> None:
    downgrade(urls.owner, "base")
    with owner_engine.connect() as c:
        left = c.execute(
            text(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' "
                "AND table_name <> 'alembic_version'"
            )
        ).scalar_one()
    assert left == 0
    upgrade(urls.owner)
    # Re-seed so later tests in the session still have reference data.
    from services.ledger import seed
    from tests.integration.ledger.conftest import TOKENS

    seed.run(urls.owner, tokens=TOKENS)
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM suppliers")).scalar_one() > 0
