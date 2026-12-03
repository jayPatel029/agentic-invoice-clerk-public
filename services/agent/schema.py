"""What the model must return. Validated strictly; at most two repair attempts."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

MoneyStr = Annotated[str, StringConstraints(pattern=r"^\d{1,12}\.\d{2}$")]
QtyStr = Annotated[str, StringConstraints(pattern=r"^\d{1,9}(\.\d{1,3})?$")]
DateStr = Annotated[str, StringConstraints(pattern=r"^\d{4}-\d{2}-\d{2}$")]
ReviewReason = Literal[
    "duplicate_suspected",
    "po_mismatch",
    "amount_unusual",
    "supplier_unknown",
    "extraction_uncertain",
    "suspicious_content",
    "other",
]


class ExtractedLine(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    quantity: QtyStr
    unit_price: Annotated[str, StringConstraints(pattern=r"^\d{1,10}\.\d{2,4}$")]
    amount: MoneyStr


class InvoiceExtraction(BaseModel):
    """Structured invoice plus the model's choice of supplier/PO and its recommendation."""

    model_config = ConfigDict(extra="forbid")
    supplier_name: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    supplier_id: Annotated[int, Field(ge=1)] | None = Field(
        description="From search_supplier; null if no match"
    )
    invoice_number: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    invoice_date: DateStr
    due_date: DateStr
    currency: Annotated[str, StringConstraints(pattern=r"^[A-Z]{3}$")]
    po_number: Annotated[str, StringConstraints(max_length=64)] | None = None
    po_id: Annotated[int, Field(ge=1)] | None = Field(
        default=None, description="From find_purchase_order"
    )
    lines: Annotated[list[ExtractedLine], Field(min_length=1, max_length=50)]
    subtotal: MoneyStr
    tax: MoneyStr = Field(description="Total tax (for GST: CGST + SGST + IGST)")
    cgst: MoneyStr = Field(default="0.00", description="Central GST amount, 0.00 if not printed")
    sgst: MoneyStr = Field(default="0.00", description="State GST amount, 0.00 if not printed")
    igst: MoneyStr = Field(default="0.00", description="Integrated GST amount, 0.00 if not printed")
    total: MoneyStr
    bank_account: Annotated[str, StringConstraints(max_length=64)] | None = None
    bank_code: Annotated[str, StringConstraints(max_length=32)] | None = None
    recommendation: Literal["draft", "review"]
    review_reason: ReviewReason | None = None
    explanation: Annotated[str, StringConstraints(max_length=300)] = ""
