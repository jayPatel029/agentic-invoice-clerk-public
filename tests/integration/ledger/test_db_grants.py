"""Second line of defence: the database itself refuses forbidden actions.

These tests skip the API entirely. They connect as the service login role
(ledger_app), switch to a business role with SET ROLE, and try raw SQL.
"""

from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from sqlalchemy import Connection, Engine, make_url, text
from sqlalchemy.exc import DBAPIError, InternalError, ProgrammingError

from tests.integration.ledger.conftest import Urls

pytestmark = pytest.mark.integration


@contextmanager
def as_role(engine: Engine, role: str | None) -> Iterator[Connection]:
    with engine.connect() as c:
        tx = c.begin()
        if role:
            c.execute(text(f"SET LOCAL ROLE {role}"))
        try:
            yield c
        finally:
            tx.rollback()


def insert_draft(
    owner_engine: Engine, app_engine: Engine | None = None, status_after: str | None = None
) -> int:
    """Insert a draft as the table owner; optionally post it via the approver role."""
    with owner_engine.begin() as c:
        bill_id: int = c.execute(
            text(
                "INSERT INTO bills (supplier_id, po_id, invoice_number, invoice_number_norm, "
                "invoice_date, due_date, currency, subtotal, tax, total, idempotency_key, "
                "request_sha256, created_by, source_sha256) VALUES (1, 1, 'X-1', 'X1', "
                "'2026-11-01', '2026-12-01', 'EUR', 100, 21, 121, 'k-x1', :h, 'test', :h) "
                "RETURNING id"
            ),
            {"h": "b" * 64},
        ).scalar_one()
    if status_after:
        assert app_engine is not None
        with app_engine.connect() as c, c.begin():
            c.execute(text("SET LOCAL ROLE approver"))
            c.execute(text("UPDATE bills SET status = 'posted' WHERE id = :i"), {"i": bill_id})
    return bill_id


def expect_denied(c: Connection, sql: str, **params: object) -> None:
    with pytest.raises((ProgrammingError, InternalError, DBAPIError)) as e:
        c.execute(text(sql), params)
    assert "permission denied" in str(e.value) or "not allowed" in str(e.value)


# --- agent_limited -------------------------------------------------------------


def test_agent_cannot_post_bill(app_engine: Engine, owner_engine: Engine) -> None:
    bill = insert_draft(owner_engine)
    with as_role(app_engine, "agent_limited") as c:
        expect_denied(c, "UPDATE bills SET status = 'posted' WHERE id = :i", i=bill)


def test_agent_cannot_create_payment(app_engine: Engine, owner_engine: Engine) -> None:
    bill = insert_draft(owner_engine, app_engine, status_after="posted")
    with as_role(app_engine, "agent_limited") as c:
        expect_denied(
            c,
            "INSERT INTO payments (bill_id, bank_account_id, amount, status, created_by) "
            "VALUES (:b, 1, 121, 'created', 'agent')",
            b=bill,
        )


def test_agent_cannot_change_bank_details(app_engine: Engine) -> None:
    with as_role(app_engine, "agent_limited") as c:
        expect_denied(
            c,
            "INSERT INTO supplier_bank_accounts (supplier_id, account_number, bank_code, verified) "
            "VALUES (1, 'ZZ00 0000', 'ZZBANK', true)",
        )
    with as_role(app_engine, "agent_limited") as c:
        expect_denied(c, "UPDATE supplier_bank_accounts SET verified = true")


def test_agent_cannot_read_bank_account_numbers(app_engine: Engine) -> None:
    with as_role(app_engine, "agent_limited") as c:
        expect_denied(c, "SELECT account_number FROM supplier_bank_accounts")
    with as_role(app_engine, "agent_limited") as c:
        assert c.execute(text("SELECT id, verified FROM supplier_bank_accounts")).all()


def test_agent_cannot_read_api_clients(app_engine: Engine) -> None:
    with as_role(app_engine, "agent_limited") as c:
        expect_denied(c, "SELECT token_hash FROM api_clients")


def test_agent_cannot_insert_bill_as_posted(app_engine: Engine) -> None:
    with as_role(app_engine, "agent_limited") as c:
        expect_denied(
            c,
            "INSERT INTO bills (supplier_id, invoice_number, invoice_number_norm, invoice_date, "
            "due_date, currency, subtotal, tax, total, idempotency_key, request_sha256, "
            "created_by, source_sha256, status) VALUES (1, 'Y', 'Y', '2026-11-01', '2026-12-01', "
            "'EUR', 1, 0, 1, 'k-y', :h, 'a', :h, 'posted')",
            h="c" * 64,
        )


# --- approver ------------------------------------------------------------------


def test_approver_cannot_mark_paid(app_engine: Engine, owner_engine: Engine) -> None:
    bill = insert_draft(owner_engine, app_engine, status_after="posted")
    with as_role(app_engine, "approver") as c:
        expect_denied(c, "UPDATE bills SET status = 'paid' WHERE id = :i", i=bill)


def test_approver_cannot_change_amounts(app_engine: Engine, owner_engine: Engine) -> None:
    bill = insert_draft(owner_engine)
    with as_role(app_engine, "approver") as c:
        expect_denied(c, "UPDATE bills SET total = 1 WHERE id = :i", i=bill)


def test_approver_cannot_pay(app_engine: Engine, owner_engine: Engine) -> None:
    bill = insert_draft(owner_engine, app_engine, status_after="posted")
    with as_role(app_engine, "approver") as c:
        expect_denied(
            c,
            "INSERT INTO payments (bill_id, bank_account_id, amount, status, created_by) "
            "VALUES (:b, 1, 121, 'created', 'x')",
            b=bill,
        )


# --- state machine in the database --------------------------------------------


def test_trigger_blocks_skipping_states(app_engine: Engine, owner_engine: Engine) -> None:
    bill = insert_draft(owner_engine)
    with as_role(app_engine, "finance_admin") as c:
        expect_denied(c, "UPDATE bills SET status = 'paid' WHERE id = :i", i=bill)


def test_trigger_blocks_leaving_rejected(app_engine: Engine, owner_engine: Engine) -> None:
    bill = insert_draft(owner_engine)
    with app_engine.connect() as c, c.begin():
        c.execute(text("SET LOCAL ROLE approver"))
        c.execute(text("UPDATE bills SET status = 'rejected' WHERE id = :i"), {"i": bill})
    with as_role(app_engine, "approver") as c:
        expect_denied(c, "UPDATE bills SET status = 'posted' WHERE id = :i", i=bill)


# --- login role and deletes ----------------------------------------------------


def test_login_role_alone_cannot_read_business_tables(app_engine: Engine) -> None:
    with as_role(app_engine, None) as c:
        expect_denied(c, "SELECT * FROM bills")


@pytest.mark.parametrize("target", ["ledger_owner", "superuser"])
def test_login_role_cannot_become_owner_or_superuser(
    app_engine: Engine, urls: Urls, target: str
) -> None:
    name = make_url(urls.superuser).username if target == "superuser" else target
    with as_role(app_engine, None) as c:
        expect_denied(c, f'SET ROLE "{name}"')


@pytest.mark.parametrize("role", ["agent_limited", "approver", "finance_admin"])
def test_no_business_role_can_delete_bills(
    app_engine: Engine, owner_engine: Engine, role: str
) -> None:
    insert_draft(owner_engine)
    with as_role(app_engine, role) as c:
        expect_denied(c, "DELETE FROM bills")
