"""Backend adapter interface: one typed method per allowed business operation.

There is no generic "call any endpoint" method. Payments and bank changes are
not on this interface at all.
"""

from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from typing import Protocol


@dataclass(frozen=True)
class SupplierInfo:
    id: int
    name: str
    active: bool


@dataclass(frozen=True)
class PurchaseOrderInfo:
    id: int
    supplier_id: int
    number: str
    total: Decimal
    currency: str
    status: str


@dataclass(frozen=True)
class BillInfo:
    id: int
    supplier_id: int
    po_id: int | None
    invoice_number: str
    currency: str
    subtotal: Decimal
    tax: Decimal
    total: Decimal
    status: str


@dataclass(frozen=True)
class FlagInfo:
    id: int
    bill_id: int
    code: str
    note: str | None


@dataclass(frozen=True)
class DraftLine:
    description: str
    quantity: Decimal
    unit_price: Decimal
    amount: Decimal


@dataclass(frozen=True)
class DraftBill:
    supplier_id: int
    po_id: int | None
    invoice_number: str
    invoice_date: date
    due_date: date
    currency: str
    subtotal: Decimal
    tax: Decimal
    total: Decimal
    source_sha256: str
    lines: tuple[DraftLine, ...]


class BackendError(Exception):
    """The backend refused a valid request (business rule). Safe to show its code to the agent."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class BackendUnavailable(Exception):
    """Transport failure, timeout, 5xx or unexpected response."""


class BackendAdapter(Protocol):
    def search_suppliers(self, query: str, limit: int) -> list[SupplierInfo]: ...
    def get_supplier(self, supplier_id: int) -> SupplierInfo | None: ...
    def find_purchase_orders(
        self, supplier_id: int, number: str | None
    ) -> list[PurchaseOrderInfo]: ...
    def find_bills(self, supplier_id: int, invoice_number: str) -> list[BillInfo]: ...
    def check_bank_account(
        self, supplier_id: int, account_number: str, bank_code: str | None
    ) -> str: ...
    def get_bill(self, bill_id: int) -> BillInfo | None: ...
    def create_draft_bill(self, draft: DraftBill, idempotency_key: str) -> BillInfo: ...
    def add_flag(self, bill_id: int, code: str, note: str | None) -> FlagInfo: ...
    def post_bill(self, bill_id: int) -> BillInfo:
        """Uses the approver credential. Called only after a verified human approval (M6)."""
        ...
