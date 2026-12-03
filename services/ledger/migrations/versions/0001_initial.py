"""Initial ledger schema, status trigger and role grants.

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

MONEY = sa.Numeric(14, 2)


def _id() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column("id", sa.Integer, sa.Identity(), primary_key=True)


def _now() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
    )


CURRENCY_CHECK = "currency ~ '^[A-Z]{3}$'"

STATUS_TRIGGER = """
CREATE FUNCTION bills_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    who text := current_user;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'draft' THEN
            RAISE EXCEPTION 'bill must be created as draft; % not allowed', NEW.status
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
        RETURN NEW;
    END IF;

    IF OLD.status = 'draft' AND NEW.status IN ('posted', 'rejected') THEN
        IF who <> 'approver' THEN
            RAISE EXCEPTION 'status change % -> % not allowed for role %', OLD.status, NEW.status, who
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    ELSIF OLD.status = 'posted' AND NEW.status = 'paid' THEN
        IF who <> 'finance_admin' THEN
            RAISE EXCEPTION 'status change % -> % not allowed for role %', OLD.status, NEW.status, who
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    ELSE
        RAISE EXCEPTION 'status change % -> % not allowed', OLD.status, NEW.status
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER bills_guard
BEFORE INSERT OR UPDATE ON bills
FOR EACH ROW EXECUTE FUNCTION bills_guard();
"""

BUSINESS_ROLES = "agent_limited, approver, finance_admin"

GRANTS = f"""
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON FUNCTION bills_guard() FROM PUBLIC;

-- Service login role: authentication lookup only.
GRANT SELECT (id, name, role, token_hash) ON api_clients TO ledger_app;

-- Reference data and bills: readable by every business role.
GRANT SELECT ON suppliers, purchase_orders, bills, bill_lines, bill_flags TO {BUSINESS_ROLES};

-- Bank accounts: account numbers only for finance_admin.
GRANT SELECT (id, supplier_id, verified) ON supplier_bank_accounts TO agent_limited, approver;
GRANT SELECT, INSERT ON supplier_bank_accounts TO finance_admin;

-- agent_limited: create drafts and flags. No UPDATE, so it can never change status.
GRANT INSERT (supplier_id, po_id, invoice_number, invoice_number_norm, invoice_date, due_date,
              currency, subtotal, tax, total, idempotency_key, request_sha256, created_by,
              source_sha256) ON bills TO agent_limited;
GRANT INSERT (bill_id, description, quantity, unit_price, amount) ON bill_lines TO agent_limited;
GRANT INSERT (bill_id, code, note, created_by) ON bill_flags TO agent_limited;

-- Status only. Which transition each role may make is enforced by bills_guard().
GRANT UPDATE (status) ON bills TO approver, finance_admin;

-- Payments: finance_admin only.
GRANT SELECT, INSERT ON payments TO finance_admin;
"""


def upgrade() -> None:
    op.create_table(
        "suppliers",
        _id(),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("tax_id", sa.String(64), nullable=False),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("active", sa.Boolean, nullable=False, server_default=sa.true()),
    )
    op.create_table(
        "supplier_bank_accounts",
        _id(),
        sa.Column("supplier_id", sa.Integer, sa.ForeignKey("suppliers.id"), nullable=False),
        sa.Column("account_number", sa.String(64), nullable=False),
        sa.Column("bank_code", sa.String(32), nullable=False),
        sa.Column("verified", sa.Boolean, nullable=False, server_default=sa.false()),
    )
    op.create_table(
        "purchase_orders",
        _id(),
        sa.Column("supplier_id", sa.Integer, sa.ForeignKey("suppliers.id"), nullable=False),
        sa.Column("number", sa.String(64), nullable=False),
        sa.Column("total", MONEY, nullable=False),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.UniqueConstraint("supplier_id", "number", name="uq_purchase_orders_supplier_number"),
        sa.CheckConstraint("total >= 0", name="ck_po_total"),
        sa.CheckConstraint(CURRENCY_CHECK, name="ck_po_currency"),
        sa.CheckConstraint("status IN ('open', 'closed')", name="ck_po_status"),
    )
    op.create_table(
        "bills",
        _id(),
        sa.Column("supplier_id", sa.Integer, sa.ForeignKey("suppliers.id"), nullable=False),
        sa.Column("po_id", sa.Integer, sa.ForeignKey("purchase_orders.id")),
        sa.Column("invoice_number", sa.String(64), nullable=False),
        sa.Column("invoice_number_norm", sa.String(64), nullable=False),
        sa.Column("invoice_date", sa.Date, nullable=False),
        sa.Column("due_date", sa.Date, nullable=False),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("subtotal", MONEY, nullable=False),
        sa.Column("tax", MONEY, nullable=False),
        sa.Column("total", MONEY, nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="draft"),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("request_sha256", sa.String(64), nullable=False),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("source_sha256", sa.String(64), nullable=False),
        _now(),
        sa.UniqueConstraint("supplier_id", "invoice_number_norm", name="uq_bills_supplier_invoice"),
        sa.UniqueConstraint("idempotency_key", name="uq_bills_idempotency_key"),
        sa.CheckConstraint(
            "status IN ('draft', 'posted', 'paid', 'rejected')", name="ck_bills_status"
        ),
        sa.CheckConstraint("subtotal >= 0 AND tax >= 0", name="ck_bills_nonnegative"),
        sa.CheckConstraint("total = subtotal + tax", name="ck_bills_total"),
        sa.CheckConstraint("due_date >= invoice_date", name="ck_bills_dates"),
        sa.CheckConstraint(CURRENCY_CHECK, name="ck_bills_currency"),
        sa.CheckConstraint("invoice_number_norm ~ '^[0-9A-Z]+$'", name="ck_bills_invoice_norm"),
    )
    op.create_table(
        "bill_lines",
        _id(),
        sa.Column("bill_id", sa.Integer, sa.ForeignKey("bills.id"), nullable=False),
        sa.Column("description", sa.String(500), nullable=False),
        sa.Column("quantity", sa.Numeric(12, 3), nullable=False),
        sa.Column("unit_price", sa.Numeric(14, 4), nullable=False),
        sa.Column("amount", MONEY, nullable=False),
        sa.CheckConstraint(
            "quantity > 0 AND unit_price >= 0 AND amount >= 0", name="ck_bill_lines_values"
        ),
    )
    op.create_table(
        "bill_flags",
        _id(),
        sa.Column("bill_id", sa.Integer, sa.ForeignKey("bills.id"), nullable=False),
        sa.Column("code", sa.String(64), nullable=False),
        sa.Column("note", sa.String(500)),
        sa.Column("created_by", sa.String(100), nullable=False),
        _now(),
        sa.CheckConstraint("code ~ '^[a-z0-9_]{1,64}$'", name="ck_bill_flags_code"),
    )
    op.create_table(
        "payments",
        _id(),
        sa.Column("bill_id", sa.Integer, sa.ForeignKey("bills.id"), nullable=False),
        sa.Column(
            "bank_account_id",
            sa.Integer,
            sa.ForeignKey("supplier_bank_accounts.id"),
            nullable=False,
        ),
        sa.Column("amount", MONEY, nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_by", sa.String(100), nullable=False),
        _now(),
        sa.UniqueConstraint("bill_id", name="uq_payments_bill"),
        sa.CheckConstraint("amount > 0", name="ck_payments_amount"),
        sa.CheckConstraint("status IN ('created')", name="ck_payments_status"),
    )
    op.create_table(
        "api_clients",
        _id(),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.CheckConstraint(
            "role IN ('agent_limited', 'approver', 'finance_admin')", name="ck_api_clients_role"
        ),
        sa.CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name="ck_api_clients_hash"),
    )
    op.execute(STATUS_TRIGGER)
    op.execute(GRANTS)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS bills_guard ON bills")
    op.execute("DROP FUNCTION IF EXISTS bills_guard()")
    for table in (
        "api_clients",
        "payments",
        "bill_flags",
        "bill_lines",
        "bills",
        "purchase_orders",
        "supplier_bank_accounts",
        "suppliers",
    ):
        op.drop_table(table)
