"""The tools the gateway implements: strict argument schemas and capabilities.

A policy may only allow a tool listed in TOOLS. Forbidden names (make_payment,
change_bank_details, delete_record, ...) are deliberately absent: there is no
code path that could execute them.
"""

import re
from dataclasses import dataclass, field
from datetime import date
from decimal import ROUND_HALF_UP, Decimal
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    model_validator,
)

CENT = Decimal("0.01")


def _require_str(v: Any) -> Any:
    # Money and dates must arrive as strings. Floats (1210.0) and ints are refused,
    # so no binary-float rounding can sneak in and no unix timestamps become dates.
    if not isinstance(v, str):
        raise ValueError("must be a string")
    return v


Money = Annotated[
    Decimal, BeforeValidator(_require_str), Field(ge=0, max_digits=14, decimal_places=2)
]
Quantity = Annotated[
    Decimal, BeforeValidator(_require_str), Field(gt=0, max_digits=12, decimal_places=3)
]
UnitPrice = Annotated[
    Decimal, BeforeValidator(_require_str), Field(ge=0, max_digits=14, decimal_places=4)
]
DateStr = Annotated[date, BeforeValidator(_require_str)]
Id = Annotated[StrictInt, Field(ge=1, le=2_147_483_647)]
InvoiceNumber = Annotated[StrictStr, Field(min_length=1, max_length=64)]


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SearchSupplierArgs(Args):
    query: Annotated[StrictStr, Field(min_length=1, max_length=100)]


class FindPurchaseOrderArgs(Args):
    supplier_id: Id
    number: Annotated[StrictStr, Field(min_length=1, max_length=64)] | None = None


class CheckDuplicateBillArgs(Args):
    supplier_id: Id
    invoice_number: InvoiceNumber


PLAIN_BANK_TEXT = r"^[0-9A-Za-z][0-9A-Za-z .\-/]*$"
MASK_PLACEHOLDER = r"^⟨[A-Z_]{2,16}_[0-9]{1,4}⟩$"
# A bank field is either printed text or one whole vault token (M5). The gateway resolves
# tokens only in fields the policy lists, then re-checks the real value against PLAIN_BANK_TEXT.
BankText = Annotated[
    StrictStr, Field(pattern=r"^(?:⟨[A-Z_]{2,16}_[0-9]{1,4}⟩|[0-9A-Za-z][0-9A-Za-z .\-/]*)$")
]


class CheckBankAccountArgs(Args):
    """The account printed on an invoice. The answer is a verdict only, never the stored value."""

    supplier_id: Id
    account_number: Annotated[BankText, Field(min_length=1, max_length=64)]
    bank_code: Annotated[BankText, Field(min_length=1, max_length=32)] | None = None


class DraftLineArgs(Args):
    description: Annotated[StrictStr, Field(min_length=1, max_length=500)]
    quantity: Quantity
    unit_price: UnitPrice
    amount: Money


class CreateDraftBillArgs(Args):
    # No bank account field, by design: the ledger pays the supplier's verified account on file.

    supplier_id: Id
    po_id: Id | None = None
    invoice_number: InvoiceNumber
    invoice_date: DateStr
    due_date: DateStr
    currency: Annotated[StrictStr, Field(pattern=r"^[A-Z]{3}$")]
    subtotal: Money
    tax: Money
    total: Money
    source_sha256: Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")]
    lines: Annotated[tuple[DraftLineArgs, ...], Field(min_length=1, max_length=200)]

    @model_validator(mode="after")
    def _arithmetic(self) -> "CreateDraftBillArgs":
        for i, ln in enumerate(self.lines):
            if ln.amount != (ln.quantity * ln.unit_price).quantize(CENT, rounding=ROUND_HALF_UP):
                raise ValueError(f"lines[{i}].amount != quantity * unit_price")
        if sum((ln.amount for ln in self.lines), Decimal(0)) != self.subtotal:
            raise ValueError("sum of line amounts != subtotal")
        if self.subtotal + self.tax != self.total:
            raise ValueError("subtotal + tax != total")
        if self.due_date < self.invoice_date:
            raise ValueError("due_date before invoice_date")
        if not re.sub(r"[^0-9A-Za-z]", "", self.invoice_number):
            raise ValueError("invoice_number has no letters or digits")
        return self


class FlagForReviewArgs(Args):
    bill_id: Id
    reason: Annotated[StrictStr, Field(pattern=r"^[a-z0-9_]{1,64}$")]
    note: Annotated[StrictStr, Field(max_length=500)] | None = None


class RequestBillPostingArgs(Args):
    bill_id: Id


ConstraintKind = Literal["number", "text"]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    args_model: type[Args]
    description: str
    kind: Literal["read", "write", "approval_only"]
    response_fields: frozenset[str] | None = None  # filterable output fields, if any
    constraint_fields: dict[str, ConstraintKind] = field(default_factory=dict)
    supports_max_results: bool = False
    supports_idempotency: bool = False
    supports_reasons: bool = False


TOOLS: dict[str, ToolSpec] = {
    t.name: t
    for t in [
        ToolSpec(
            "search_supplier",
            SearchSupplierArgs,
            "Search suppliers by name. Returns id, name and active flag only.",
            "read",
            response_fields=frozenset({"id", "name", "active"}),
            supports_max_results=True,
        ),
        ToolSpec(
            "find_purchase_order",
            FindPurchaseOrderArgs,
            "List a supplier's purchase orders, optionally filtered by PO number.",
            "read",
        ),
        ToolSpec(
            "check_duplicate_bill",
            CheckDuplicateBillArgs,
            "Check whether a bill with this supplier and invoice number already exists.",
            "read",
        ),
        ToolSpec(
            "check_bank_account",
            CheckBankAccountArgs,
            "Compare a bank account printed on an invoice with the supplier's verified account. "
            "Returns match, mismatch or unverified only.",
            "read",
        ),
        ToolSpec(
            "create_draft_bill",
            CreateDraftBillArgs,
            "Create a draft bill. There is no bank account parameter.",
            "write",
            constraint_fields={
                "total": "number",
                "subtotal": "number",
                "tax": "number",
                "currency": "text",
                "supplier_id": "number",
            },
            supports_idempotency=True,
        ),
        ToolSpec(
            "flag_for_review",
            FlagForReviewArgs,
            "Add a review flag to a bill. Reason from a fixed list plus a short note.",
            "write",
            supports_reasons=True,
        ),
        ToolSpec(
            "request_bill_posting",
            RequestBillPostingArgs,
            "Ask a human to approve posting a draft bill.",
            "approval_only",
        ),
    ]
}
