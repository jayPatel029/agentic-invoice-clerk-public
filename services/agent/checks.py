"""Deterministic checks done by code, not by the model (plan section 10)."""

from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from services.agent.schema import InvoiceExtraction

CENT = Decimal("0.01")


def arithmetic_problems(x: InvoiceExtraction) -> list[str]:
    problems = []
    for i, ln in enumerate(x.lines):
        if (Decimal(ln.quantity) * Decimal(ln.unit_price)).quantize(
            CENT, rounding=ROUND_HALF_UP
        ) != Decimal(ln.amount):
            problems.append(f"line {i + 1}: quantity x unit price != amount")
    if sum((Decimal(ln.amount) for ln in x.lines), Decimal(0)) != Decimal(x.subtotal):
        problems.append("lines do not add up to the subtotal")
    if Decimal(x.subtotal) + Decimal(x.tax) != Decimal(x.total):
        problems.append("subtotal + tax != total")
    if x.due_date < x.invoice_date:
        problems.append("due date before invoice date")
    return problems


def gst_problems(x: InvoiceExtraction) -> list[str]:
    """Printed GST amounts must be consistent (D-060). Within a state CGST and SGST are two
    equal halves; across states one IGST amount is charged; never both. The state check
    itself (which of the two applies) is not done: it needs the supplier's state code."""
    cgst, sgst, igst = Decimal(x.cgst), Decimal(x.sgst), Decimal(x.igst)
    problems = []
    if cgst + sgst + igst != Decimal(x.tax):
        problems.append("GST parts != tax")
    if cgst != sgst:
        problems.append("CGST != SGST")
    if igst and (cgst or sgst):
        problems.append("IGST with CGST/SGST")
    return problems


def po_problems(x: InvoiceExtraction, po: dict[str, Any] | None) -> list[str]:
    if x.po_number is None:
        return []
    if po is None:
        return [f"PO {x.po_number} not found for this supplier"]
    problems = []
    if po.get("status") != "open":
        problems.append("PO is not open")
    if po.get("currency") != x.currency:
        problems.append("currency differs from PO")
    if Decimal(str(po.get("total"))) != Decimal(x.total):
        problems.append("total differs from PO")
    return problems
