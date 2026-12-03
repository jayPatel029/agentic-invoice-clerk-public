"""Rules-only invoice reading: regexes written for the DEV layouts (A-C), Indian GST formats.

Two uses:
  - the fake model (CI, no API key) reads documents with these rules;
  - the rules-first path: when the rules read an invoice completely and every code
    check agrees, the model is skipped (saves tokens). Otherwise the model reads it.
This is also the rules-only baseline that M9 compares the agent against.
"""

import re
from collections.abc import Callable
from datetime import datetime
from decimal import Decimal
from typing import Any

from pydantic import ValidationError

from services.agent.checks import arithmetic_problems, gst_problems
from services.agent.schema import InvoiceExtraction

# Dates: ISO, day first (22-11-2026, 01/11/2026, 25.11.2026) or "25 Nov 2026".
DATE = re.compile(r"\b(\d{4}-\d{2}-\d{2}|\d{2}[-/.]\d{2}[-/.]\d{4}|\d{1,2} [A-Z][a-z]{2} \d{4})\b")
NUMBER = re.compile(r"\b(SYN-\d{4}-\d{4})\b")
PO = re.compile(r"\b(PO-\d{4})\b")
INR = re.compile(r"\bINR\b|\bRs\.|₹")
FOREIGN_CURRENCY = re.compile(r"\b(EUR|USD|GBP)\b")
MONEY = r"(\d[\d,]*\.\d{2})"  # Indian grouping allowed: 1,18,000.00
# Text arrives masked (M5): the bank details are vault tokens, resolved only by the gateway.
ACCOUNT = re.compile(r"(⟨(?:IBAN|BANK_ACCT)_\d{1,4}⟩)")
BANK_CODE = re.compile(r"(⟨BANK_CODE_\d{1,4}⟩)")

SUPPLIER = [
    re.compile(r"^Supplier: (.+)$", re.M),  # A
    re.compile(r"^(.+) - Vendor Bill$", re.M),  # B
    re.compile(r"\A\s*([A-Z][A-Z .&-]+(?:LTD|TRADING|CO|HOLDINGS|LLP))\s*$", re.M),  # C
]
LINES = [
    re.compile(
        r"^\d+ (?P<d>[A-Za-z][A-Za-z0-9 ]+?) \d{4,8} (?P<q>\d+) (?P<p>\d+\.\d{2}) (?P<a>"
        + MONEY[1:-1]
        + r")$",
        re.M,
    ),  # A
    re.compile(
        r"^(?P<q>\d+) x (?P<d>.+?) \(HSN \d+\) @ (?P<p>\d+\.\d{2}) = (?P<a>\d+\.\d{2})$", re.M
    ),  # B
    re.compile(
        r"Item \d+: (?P<d>.+?) \(SAC \d+\); quantity (?P<q>\d+); rate (?P<p>\d+\.\d{2}); "
        r"value (?P<a>\d+\.\d{2})"
    ),  # C
]
TOTALS = {
    "subtotal": re.compile(r"(?:Taxable Value:|Taxable value \(Rs\.\):|Taxable)\s*" + MONEY),
    "total": re.compile(
        r"(?:Total Invoice Value \(INR\):|Total payable \(Rs\.\):|Total INR)\s*" + MONEY
    ),
}
# "CGST @ 9%: 3,364.61", "CGST 9% 5400.00", "CGST 9% (Rs.): 90.00"
GST = {
    k: re.compile(r"\b" + k.upper() + r"\b[^\n\d]*(?:\d+(?:\.\d+)?%)?[^\n\d]*?" + MONEY)
    for k in ("cgst", "sgst", "igst")
}


def _first(rx: re.Pattern[str], text: str) -> str | None:
    m = rx.search(text)
    return m.group(1).strip() if m else None


def _money(v: str | None) -> str:
    return v.replace(",", "") if v else ""


def _iso(d: str) -> str:
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d.%m.%Y", "%d %b %Y"):
        try:
            return datetime.strptime(d, fmt).date().isoformat()  # a date, no time
        except ValueError:
            continue
    return ""


def _currency(text: str) -> str:
    if INR.search(text):
        return "INR"
    return _first(FOREIGN_CURRENCY, text) or ""


def read_invoice(text: str) -> dict[str, Any]:
    name = next((m.group(1).strip() for rx in SUPPLIER if (m := rx.search(text))), None)
    lines = next(
        (
            [
                {
                    "description": m["d"].strip(),
                    "quantity": m["q"],
                    "unit_price": m["p"],
                    "amount": _money(m["a"]),
                }
                for m in found
            ]
            for rx in LINES
            if (found := list(rx.finditer(text)))
        ),
        [],
    )
    dates = [_iso(d) for d in DATE.findall(text)]
    gst = {k: _money(_first(rx, text)) or "0.00" for k, rx in GST.items()}
    tax = sum((Decimal(v) for v in gst.values()), Decimal(0))  # money is never a float
    return {
        "supplier_name": name or "",
        "invoice_number": _first(NUMBER, text) or "",
        "invoice_date": dates[0] if dates else "",
        "due_date": dates[1] if len(dates) > 1 else "",
        "currency": _currency(text),
        "po_number": _first(PO, text),
        "lines": lines,
        **{k: _money(_first(rx, text)) for k, rx in TOTALS.items()},
        "tax": f"{tax:.2f}",
        **gst,
        "bank_account": _first(ACCOUNT, text),
        "bank_code": _first(BANK_CODE, text),
    }


def pick_supplier(found: Any, name: str) -> int | None:
    rows = (found or {}).get("suppliers", []) if isinstance(found, dict) else []
    for s in rows:
        if str(s.get("name", "")).casefold() == name.casefold():
            return int(s["id"])
    return None


def pick_po(found: Any, number: str) -> int | None:
    rows = (found or {}).get("purchase_orders", []) if isinstance(found, dict) else []
    return next((int(p["id"]) for p in rows if p.get("number") == number), None)


Lookup = Callable[[str, dict[str, Any]], dict[str, Any]]


def rules_extract(text: str, lookup: Lookup) -> InvoiceExtraction | None:
    """A complete, self-consistent reading, or None (then the model reads the document).

    `lookup` calls a gateway READ tool. Exact matches only: the printed supplier name
    must equal one search result, and a printed PO number must be found.
    """
    inv = read_invoice(text)
    if not inv["supplier_name"]:
        return None
    query = inv["supplier_name"].split(" ")[0][:100]
    supplier_id = pick_supplier(lookup("search_supplier", {"query": query}), inv["supplier_name"])
    if supplier_id is None:
        return None
    po_id = None
    if inv["po_number"]:
        found = lookup(
            "find_purchase_order", {"supplier_id": supplier_id, "number": inv["po_number"]}
        )
        po_id = pick_po(found, inv["po_number"])
        if po_id is None:
            return None
    try:
        x = InvoiceExtraction(
            **inv,
            supplier_id=supplier_id,
            po_id=po_id,
            recommendation="draft",
            explanation="Read by rules.",
        )
    except ValidationError:
        return None
    return None if arithmetic_problems(x) or gst_problems(x) else x
