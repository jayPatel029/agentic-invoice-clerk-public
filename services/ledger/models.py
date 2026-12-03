"""SQLAlchemy models for the ledger. Money is NUMERIC (Decimal), never float."""

from datetime import date, datetime
from decimal import Decimal

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Identity,
    Numeric,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

Money = Numeric(14, 2)
Quantity = Numeric(12, 3)
UnitPrice = Numeric(14, 4)


class Base(DeclarativeBase):
    pass


class Supplier(Base):
    __tablename__ = "suppliers"
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    tax_id: Mapped[str] = mapped_column(String(64))
    email: Mapped[str] = mapped_column(String(254))
    active: Mapped[bool] = mapped_column(server_default="true")


class SupplierBankAccount(Base):
    __tablename__ = "supplier_bank_accounts"
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    supplier_id: Mapped[int] = mapped_column(ForeignKey("suppliers.id"))
    account_number: Mapped[str] = mapped_column(String(64))
    bank_code: Mapped[str] = mapped_column(String(32))
    verified: Mapped[bool] = mapped_column(server_default="false")


class PurchaseOrder(Base):
    __tablename__ = "purchase_orders"
    __table_args__ = (UniqueConstraint("supplier_id", "number"),)
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    supplier_id: Mapped[int] = mapped_column(ForeignKey("suppliers.id"))
    number: Mapped[str] = mapped_column(String(64))
    total: Mapped[Decimal] = mapped_column(Money)
    currency: Mapped[str] = mapped_column(String(3))
    status: Mapped[str] = mapped_column(String(16))


class Bill(Base):
    __tablename__ = "bills"
    __table_args__ = (
        UniqueConstraint("supplier_id", "invoice_number_norm", name="uq_bills_supplier_invoice"),
        UniqueConstraint("idempotency_key", name="uq_bills_idempotency_key"),
    )
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    supplier_id: Mapped[int] = mapped_column(ForeignKey("suppliers.id"))
    po_id: Mapped[int | None] = mapped_column(ForeignKey("purchase_orders.id"))
    invoice_number: Mapped[str] = mapped_column(String(64))
    invoice_number_norm: Mapped[str] = mapped_column(String(64))
    invoice_date: Mapped[date]
    due_date: Mapped[date]
    currency: Mapped[str] = mapped_column(String(3))
    subtotal: Mapped[Decimal] = mapped_column(Money)
    tax: Mapped[Decimal] = mapped_column(Money)
    total: Mapped[Decimal] = mapped_column(Money)
    # server_default only: the agent role has no INSERT grant on this column.
    status: Mapped[str] = mapped_column(String(16), server_default="draft")
    idempotency_key: Mapped[str] = mapped_column(String(128))
    request_sha256: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(String(100))
    source_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())

    lines: Mapped[list["BillLine"]] = relationship(
        order_by="BillLine.id", lazy="selectin", cascade="save-update"
    )


class BillLine(Base):
    __tablename__ = "bill_lines"
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    bill_id: Mapped[int] = mapped_column(ForeignKey("bills.id"))
    description: Mapped[str] = mapped_column(String(500))
    quantity: Mapped[Decimal] = mapped_column(Quantity)
    unit_price: Mapped[Decimal] = mapped_column(UnitPrice)
    amount: Mapped[Decimal] = mapped_column(Money)


class BillFlag(Base):
    __tablename__ = "bill_flags"
    __table_args__ = (CheckConstraint("code ~ '^[a-z0-9_]{1,64}$'", name="ck_bill_flags_code"),)
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    bill_id: Mapped[int] = mapped_column(ForeignKey("bills.id"))
    code: Mapped[str] = mapped_column(String(64))
    note: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Payment(Base):
    __tablename__ = "payments"
    __table_args__ = (UniqueConstraint("bill_id", name="uq_payments_bill"),)
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    bill_id: Mapped[int] = mapped_column(ForeignKey("bills.id"))
    bank_account_id: Mapped[int] = mapped_column(ForeignKey("supplier_bank_accounts.id"))
    amount: Mapped[Decimal] = mapped_column(Money)
    status: Mapped[str] = mapped_column(String(16))
    created_by: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ApiClient(Base):
    __tablename__ = "api_clients"
    id: Mapped[int] = mapped_column(Identity(), primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    role: Mapped[str] = mapped_column(String(32))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
