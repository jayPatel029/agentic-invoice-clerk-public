"""Pydantic request and response models. Money fields are Decimal with fixed scale."""

from datetime import date, datetime
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

MoneyIn = Annotated[Decimal, Field(ge=0, max_digits=14, decimal_places=2)]
QuantityIn = Annotated[Decimal, Field(gt=0, max_digits=12, decimal_places=3)]
UnitPriceIn = Annotated[Decimal, Field(ge=0, max_digits=14, decimal_places=4)]
Currency = Annotated[str, StringConstraints(pattern=r"^[A-Z]{3}$")]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
IdempotencyKey = Annotated[
    str, StringConstraints(min_length=1, max_length=128, pattern=r"^[\x21-\x7e]+$")
]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class SupplierOut(Out):
    id: int
    name: str
    tax_id: str
    email: str
    active: bool


class PurchaseOrderOut(Out):
    id: int
    supplier_id: int
    number: str
    total: Decimal
    currency: str
    status: str


class BillLineIn(Strict):
    description: Annotated[str, StringConstraints(min_length=1, max_length=500)]
    quantity: QuantityIn
    unit_price: UnitPriceIn
    amount: MoneyIn


class DraftBillIn(Strict):
    supplier_id: int
    po_id: int | None = None
    invoice_number: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    invoice_date: date
    due_date: date
    currency: Currency
    subtotal: MoneyIn
    tax: MoneyIn
    total: MoneyIn
    source_sha256: Sha256Hex
    lines: Annotated[list[BillLineIn], Field(min_length=1, max_length=200)]


class BillLineOut(Out):
    id: int
    description: str
    quantity: Decimal
    unit_price: Decimal
    amount: Decimal


class BillOut(Out):
    id: int
    supplier_id: int
    po_id: int | None
    invoice_number: str
    invoice_number_norm: str
    invoice_date: date
    due_date: date
    currency: str
    subtotal: Decimal
    tax: Decimal
    total: Decimal
    status: str
    idempotency_key: str
    created_by: str
    source_sha256: str
    created_at: datetime
    lines: list[BillLineOut]


class FlagIn(Strict):
    code: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,64}$")]
    note: Annotated[str, StringConstraints(max_length=500)] | None = None


class BankCheckIn(Strict):
    account_number: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    bank_code: Annotated[str, StringConstraints(min_length=1, max_length=32)] | None = None


class BankCheckOut(BaseModel):
    result: Literal["match", "mismatch", "unverified"]


class FlagOut(Out):
    id: int
    bill_id: int
    code: str
    note: str | None
    created_by: str
    created_at: datetime


class BankAccountIn(Strict):
    account_number: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    bank_code: Annotated[str, StringConstraints(min_length=1, max_length=32)]
    verified: bool = False


class BankAccountOut(Out):
    id: int
    supplier_id: int
    account_number: str
    bank_code: str
    verified: bool


class PaymentIn(Strict):
    bill_id: int
    bank_account_id: int


class PaymentOut(Out):
    id: int
    bill_id: int
    bank_account_id: int
    amount: Decimal
    status: str
    created_by: str
    created_at: datetime
