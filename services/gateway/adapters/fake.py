"""In-memory backend for tests. Mirrors the ledger's seed data and key rules."""

import re
from dataclasses import replace

from services.gateway.adapters.base import (
    BackendError,
    BillInfo,
    DraftBill,
    FlagInfo,
    PurchaseOrderInfo,
    SupplierInfo,
)


def _norm(n: str) -> str:
    return re.sub(r"[^0-9A-Z]", "", n.upper())


class FakeAdapter:
    def __init__(self) -> None:
        self.suppliers: dict[int, SupplierInfo] = {}
        self.pos: dict[int, PurchaseOrderInfo] = {}
        self.bills: dict[int, BillInfo] = {}
        self.flags: list[FlagInfo] = []
        self.calls: list[str] = []  # state-changing calls only
        self.reads: list[str] = []
        self.idempotency_keys: list[str] = []
        self._by_key: dict[str, tuple[int, DraftBill]] = {}
        # (supplier_id, account, bank_code, verified)
        self.bank_accounts: list[tuple[int, str, str, bool]] = []

    @classmethod
    def seeded(cls) -> "FakeAdapter":
        from decimal import Decimal

        a = cls()
        names = [
            "Alder Synthetic Supplies Ltd",
            "Birch Fictional Parts Pvt Ltd",
            "Cedar Dormant Trading",
            "Delta Synthetic Logistics",
            "Elm Synthetic Office Goods",
            "Fir Synthetic Tools",
            "Gum Synthetic Paper Co",
        ]
        for i, n in enumerate(names, start=1):
            a.suppliers[i] = SupplierInfo(i, n, active=(i != 3))
        a.pos[1] = PurchaseOrderInfo(1, 1, "PO-1001", Decimal("1180.00"), "INR", "open")
        a.pos[2] = PurchaseOrderInfo(2, 2, "PO-2001", Decimal("590.00"), "INR", "open")
        a.bank_accounts = [
            (1, "50200041271935", "ALDB0002741", True),
            (2, "917020045588213", "BRCH0000915", False),
        ]
        return a

    def search_suppliers(self, query: str, limit: int) -> list[SupplierInfo]:
        self.reads.append("search_suppliers")
        q = query.lower()
        return [s for s in self.suppliers.values() if q in s.name.lower()][:limit]

    def get_supplier(self, supplier_id: int) -> SupplierInfo | None:
        self.reads.append("get_supplier")
        return self.suppliers.get(supplier_id)

    def find_purchase_orders(self, supplier_id: int, number: str | None) -> list[PurchaseOrderInfo]:
        self.reads.append("find_purchase_orders")
        return [
            p
            for p in self.pos.values()
            if p.supplier_id == supplier_id and number in (None, p.number)
        ]

    def find_bills(self, supplier_id: int, invoice_number: str) -> list[BillInfo]:
        self.reads.append("find_bills")
        n = _norm(invoice_number)
        return [
            b
            for b in self.bills.values()
            if b.supplier_id == supplier_id and _norm(b.invoice_number) == n
        ]

    def check_bank_account(
        self, supplier_id: int, account_number: str, bank_code: str | None
    ) -> str:
        self.reads.append("check_bank_account")
        hits = [
            v
            for s, acct, code, v in self.bank_accounts
            if s == supplier_id
            and _norm(acct) == _norm(account_number)
            and (bank_code is None or _norm(code) == _norm(bank_code))
        ]
        return "match" if any(hits) else "unverified" if hits else "mismatch"

    def get_bill(self, bill_id: int) -> BillInfo | None:
        self.reads.append("get_bill")
        return self.bills.get(bill_id)

    def create_draft_bill(self, draft: DraftBill, idempotency_key: str) -> BillInfo:
        self.calls.append("create_draft_bill")
        self.idempotency_keys.append(idempotency_key)
        if idempotency_key in self._by_key:
            bill_id, first = self._by_key[idempotency_key]
            if first != draft:
                raise BackendError("idempotency_key_reused")
            return self.bills[bill_id]
        if self.find_bills(draft.supplier_id, draft.invoice_number):
            raise BackendError("duplicate_invoice")
        bill_id = len(self.bills) + 1
        bill = BillInfo(
            bill_id,
            draft.supplier_id,
            draft.po_id,
            draft.invoice_number,
            draft.currency,
            draft.subtotal,
            draft.tax,
            draft.total,
            "draft",
        )
        self.bills[bill_id] = bill
        self._by_key[idempotency_key] = (bill_id, draft)
        return bill

    def add_flag(self, bill_id: int, code: str, note: str | None) -> FlagInfo:
        self.calls.append("add_flag")
        if bill_id not in self.bills:
            raise BackendError("bill_not_found")
        flag = FlagInfo(len(self.flags) + 1, bill_id, code, note)
        self.flags.append(flag)
        return flag

    def post_bill(self, bill_id: int) -> BillInfo:
        self.calls.append("post_bill")
        bill = self.bills.get(bill_id)
        if bill is None:
            raise BackendError("bill_not_found")
        if bill.status != "draft":
            raise BackendError("invalid_state")
        self.bills[bill_id] = replace(bill, status="posted")
        return self.bills[bill_id]
