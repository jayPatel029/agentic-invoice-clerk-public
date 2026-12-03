"""Ledger business rules. Every function runs inside a role-bound session (see db.py).

The API checks roles first; Postgres grants and the bills trigger check again.
"""

import hashlib
import json
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from services.ledger.models import (
    Bill,
    BillFlag,
    BillLine,
    Payment,
    PurchaseOrder,
    Supplier,
    SupplierBankAccount,
)
from services.ledger.normalize import normalize_invoice_number
from services.ledger.schemas import BankAccountIn, BankCheckIn, DraftBillIn, FlagIn

CENT = Decimal("0.01")


@dataclass
class LedgerError(Exception):
    status: int
    code: str
    message: str


def _invalid(code: str, message: str) -> LedgerError:
    return LedgerError(422, code, message)


# --- reads ---------------------------------------------------------------------


def search_suppliers(s: Session, q: str | None, limit: int = 20) -> list[Supplier]:
    stmt = select(Supplier).order_by(Supplier.id).limit(limit)
    if q:
        stmt = stmt.where(Supplier.name.ilike(f"%{_escape_like(q)}%", escape="\\"))
    return list(s.scalars(stmt))


def get_supplier(s: Session, supplier_id: int) -> Supplier:
    sup = s.get(Supplier, supplier_id)
    if sup is None:
        raise LedgerError(404, "supplier_not_found", "supplier not found")
    return sup


def find_purchase_orders(s: Session, supplier_id: int, number: str | None) -> list[PurchaseOrder]:
    stmt = select(PurchaseOrder).where(PurchaseOrder.supplier_id == supplier_id)
    if number:
        stmt = stmt.where(PurchaseOrder.number == number)
    return list(s.scalars(stmt.order_by(PurchaseOrder.id)))


def find_bills(s: Session, supplier_id: int, invoice_number: str) -> list[Bill]:
    try:
        norm = normalize_invoice_number(invoice_number)
    except ValueError:
        return []
    stmt = select(Bill).where(Bill.supplier_id == supplier_id, Bill.invoice_number_norm == norm)
    return list(s.scalars(stmt))


def get_bill(s: Session, bill_id: int, *, for_update: bool = False) -> Bill:
    bill = s.get(Bill, bill_id, with_for_update=for_update)
    if bill is None:
        raise LedgerError(404, "bill_not_found", "bill not found")
    return bill


def list_bank_accounts(s: Session, supplier_id: int) -> list[SupplierBankAccount]:
    get_supplier(s, supplier_id)
    stmt = select(SupplierBankAccount).where(SupplierBankAccount.supplier_id == supplier_id)
    return list(s.scalars(stmt.order_by(SupplierBankAccount.id)))


# --- create draft --------------------------------------------------------------


def request_fingerprint(body: DraftBillIn) -> str:
    """SHA-256 of a canonical form of the request. 100.0 and 100.00 hash the same."""
    data = body.model_dump(mode="python")
    data["subtotal"] = str(body.subtotal.quantize(CENT))
    data["tax"] = str(body.tax.quantize(CENT))
    data["total"] = str(body.total.quantize(CENT))
    data["invoice_date"] = body.invoice_date.isoformat()
    data["due_date"] = body.due_date.isoformat()
    data["lines"] = [
        {
            "description": ln.description,
            "quantity": str(ln.quantity.normalize()),
            "unit_price": str(ln.unit_price.normalize()),
            "amount": str(ln.amount.quantize(CENT)),
        }
        for ln in body.lines
    ]
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def _validate_draft(s: Session, body: DraftBillIn) -> str:
    try:
        norm = normalize_invoice_number(body.invoice_number)
    except ValueError as e:
        raise _invalid("invoice_number_invalid", str(e)) from e
    if body.due_date < body.invoice_date:
        raise _invalid("due_before_invoice", "due_date is before invoice_date")
    for i, ln in enumerate(body.lines):
        expected = (ln.quantity * ln.unit_price).quantize(CENT, rounding=ROUND_HALF_UP)
        if ln.amount != expected:
            raise _invalid("line_amount_mismatch", f"line {i}: amount != quantity * unit_price")
    if sum((ln.amount for ln in body.lines), Decimal(0)) != body.subtotal:
        raise _invalid("lines_mismatch", "sum of line amounts != subtotal")
    if body.subtotal + body.tax != body.total:
        raise _invalid("totals_mismatch", "subtotal + tax != total")

    supplier = s.get(Supplier, body.supplier_id)
    if supplier is None:
        raise _invalid("supplier_not_found", "supplier not found")
    if not supplier.active:
        raise _invalid("supplier_inactive", "supplier is inactive")
    if body.po_id is not None:
        po = s.get(PurchaseOrder, body.po_id)
        if po is None or po.supplier_id != body.supplier_id or po.currency != body.currency:
            raise _invalid(
                "po_mismatch", "purchase order missing or does not match supplier/currency"
            )
        if po.status != "open":
            raise _invalid("po_not_open", "purchase order is not open")
    return norm


def _by_key(s: Session, key: str) -> Bill | None:
    return s.scalars(select(Bill).where(Bill.idempotency_key == key)).first()


def _replay(existing: Bill, fingerprint: str) -> Bill:
    if existing.request_sha256 != fingerprint:
        raise LedgerError(
            409, "idempotency_key_reused", "idempotency key used with a different request"
        )
    return existing


def create_draft(s: Session, body: DraftBillIn, key: str, created_by: str) -> tuple[Bill, bool]:
    """Create a draft bill. Returns (bill, created). Same key + same body returns the first bill."""
    fingerprint = request_fingerprint(body)
    existing = _by_key(s, key)
    if existing is not None:
        return _replay(existing, fingerprint), False

    norm = _validate_draft(s, body)
    dup = s.scalars(
        select(Bill.id).where(
            Bill.supplier_id == body.supplier_id, Bill.invoice_number_norm == norm
        )
    ).first()
    if dup is not None:
        raise LedgerError(409, "duplicate_invoice", f"invoice already recorded as bill {dup}")

    bill = Bill(
        supplier_id=body.supplier_id,
        po_id=body.po_id,
        invoice_number=body.invoice_number,
        invoice_number_norm=norm,
        invoice_date=body.invoice_date,
        due_date=body.due_date,
        currency=body.currency,
        subtotal=body.subtotal,
        tax=body.tax,
        total=body.total,
        idempotency_key=key,
        request_sha256=fingerprint,
        created_by=created_by,
        source_sha256=body.source_sha256,
        lines=[
            BillLine(
                description=ln.description,
                quantity=ln.quantity,
                unit_price=ln.unit_price,
                amount=ln.amount,
            )
            for ln in body.lines
        ],
    )
    try:
        with s.begin_nested():
            s.add(bill)
            s.flush()
    except IntegrityError as e:
        # Lost a race with a concurrent request. The savepoint keeps the role.
        existing = _by_key(s, key)
        if existing is not None:
            return _replay(existing, fingerprint), False
        raise LedgerError(409, "duplicate_invoice", "invoice already recorded") from e
    s.refresh(bill)
    return bill, True


# --- flags, state changes, payments, bank details -----------------------------


def bank_check(s: Session, supplier_id: int, body: BankCheckIn) -> str:
    """Compare in the database (SECURITY DEFINER function); only the verdict comes back."""
    return str(
        s.execute(
            text("SELECT bank_account_check(:s, :a, :b)"),
            {"s": supplier_id, "a": body.account_number, "b": body.bank_code},
        ).scalar_one()
    )


def add_flag(s: Session, bill_id: int, body: FlagIn, created_by: str) -> BillFlag:
    get_bill(s, bill_id)
    flag = BillFlag(bill_id=bill_id, code=body.code, note=body.note, created_by=created_by)
    s.add(flag)
    s.flush()
    s.refresh(flag)
    return flag


def _transition(s: Session, bill_id: int, allowed_from: str, to: str) -> Bill:
    bill = get_bill(s, bill_id, for_update=True)
    if bill.status != allowed_from:
        raise LedgerError(409, "invalid_state", f"cannot change bill from {bill.status} to {to}")
    bill.status = to
    s.flush()
    return bill


def post_bill(s: Session, bill_id: int) -> Bill:
    return _transition(s, bill_id, "draft", "posted")


def reject_bill(s: Session, bill_id: int) -> Bill:
    return _transition(s, bill_id, "draft", "rejected")


def create_payment(s: Session, bill_id: int, bank_account_id: int, created_by: str) -> Payment:
    bill = get_bill(s, bill_id, for_update=True)
    if bill.status != "posted":
        raise LedgerError(409, "invalid_state", f"cannot pay a bill in state {bill.status}")
    account = s.get(SupplierBankAccount, bank_account_id)
    if account is None or account.supplier_id != bill.supplier_id:
        raise _invalid(
            "bank_account_mismatch", "bank account missing or belongs to another supplier"
        )
    if not account.verified:
        raise _invalid("bank_account_unverified", "bank account is not verified")
    payment = Payment(
        bill_id=bill.id,
        bank_account_id=account.id,
        amount=bill.total,
        status="created",
        created_by=created_by,
    )
    s.add(payment)
    bill.status = "paid"
    s.flush()
    s.refresh(payment)
    return payment


def add_bank_account(s: Session, supplier_id: int, body: BankAccountIn) -> SupplierBankAccount:
    get_supplier(s, supplier_id)
    account = SupplierBankAccount(
        supplier_id=supplier_id,
        account_number=body.account_number,
        bank_code=body.bank_code,
        verified=body.verified,
    )
    s.add(account)
    s.flush()
    s.refresh(account)
    return account


def _escape_like(q: str) -> str:
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
