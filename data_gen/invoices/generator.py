"""Synthetic Indian invoice PDFs with ground truth (India-first scope, D-057). All names,
numbers and accounts are fictional.

Layouts A-C are "dev" layouts (the fake model and rules are built against them):
  A  GST tax invoice (table with HSN, CGST/SGST or IGST rows, amount in words)
  B  compact vendor bill (key | value lines)
  C  service invoice (SAC codes, "Rs." amounts)
Layouts D-E are HOLDOUT layouts: never used while developing parsers, only for evaluation:
  D  bilingual Hindi (transliterated) / English labels, Indian digit grouping, totals first
  E  narrow purchase-bill receipt
Layout F is the one FOREIGN invoice (EUR, German labels): it must go to review as
unsupported_format (D-059).

Dates are printed day first (Indian convention) in most layouts; ground truth is ISO.
Tax: within Maharashtra (the buyer's state) CGST + SGST, otherwise IGST; rate 5, 12 or 18%.

Variants and the outcome the pipeline should reach:

  clean             -> done              (draft bill)
  noisy             -> done              (extra text, odd spacing)
  duplicate         -> needs_review      (same invoice number, new file)
  po_mismatch       -> needs_review      (draft + po_mismatch flag)
  arithmetic_error  -> needs_review      (lines do not add up; no draft)
  gst_mismatch      -> needs_review      (CGST and SGST differ; no draft)
  bank_mismatch     -> needs_review      (draft + bank_mismatch flag)
  unknown_supplier  -> needs_review
  inactive_supplier -> needs_review
  over_threshold    -> awaiting_approval (total > 50000)
  foreign           -> needs_review      (EUR invoice, layout F)
  scanned           -> needs_review      (image only, no text layer; OCR deferred)

  python -m data_gen.invoices.generator OUT_DIR [--count N] [--seed S]
"""

import argparse
import hashlib
import io
import json
import random
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any

from fpdf import FPDF

CENT = Decimal("0.01")
DEV_LAYOUTS = ("A", "B", "C")
HOLDOUT_LAYOUTS = ("D", "E")
FOREIGN_LAYOUT = "F"
BUYER_STATE = "27"  # the buyer (our synthetic company) is in Maharashtra
BUYER = "Synthetic Buyer Pvt Ltd, GSTIN 27AAGCS5530P1ZU, Pune 411001"
STATES = {"27": "Maharashtra", "29": "Karnataka", "24": "Gujarat", "33": "Tamil Nadu"}

# Mirrors the ledger seed (services/ledger/seed.py). Realistic formats, fictional values (D-053):
# GSTINs carry valid check characters; bank-code prefixes are made up; emails use the
# reserved .example domain. Phone numbers are random and could exist; they never leave
# the machine unmasked.
SUPPLIERS: dict[str, dict[str, Any]] = {
    "alder": {
        "id": 1,
        "name": "Alder Synthetic Supplies Ltd",
        "state": "27",
        "account": "50200041271935",
        "bank_code": "ALDB0002741",
        "contact": "Rohan Kulkarni",
        "email": "ap@alder.example",
        "phone": "+91 22 4012 3456",
        "address": "Unit 14, Laxmi Industrial Estate, Andheri East, Mumbai 400093",
        "tax_id": "27AAACA4127K1ZT",
        "pan": "AAACA4127K",
    },
    "birch": {
        "id": 2,
        "name": "Birch Fictional Parts Pvt Ltd",
        "state": "29",
        "account": "917020045588213",
        "bank_code": "BRCH0000915",
        "contact": "Ananya Rao",
        "email": "billing@birch.example",
        "phone": "+91 80 4123 7788",
        "address": "42, 2nd Cross, Peenya Industrial Area, Bengaluru 560058",
        "tax_id": "29AABCB7735M1Z7",
        "pan": "AABCB7735M",
    },
    "cedar": {
        "id": 3,
        "name": "Cedar Dormant Trading",
        "state": "29",
        "account": "50100045219876",
        "bank_code": "CEDR0004521",
        "contact": "Priya Raman",
        "email": "accounts@cedar.example",
        "phone": "+91 98450 12345",
        "address": "22 Lakeview Road, Bengaluru 560001",
        "tax_id": "29AACCC4521K1ZN",
        "pan": "AACCC4521K",
    },
    "unknown": {
        "id": None,
        "name": "Quartz Imaginary Holdings Pvt Ltd",
        "state": "24",
        "account": "33100078812345",
        "bank_code": "QRTZ0003310",
        "contact": "Hetal Shah",
        "email": "invoices@quartz.example",
        "phone": "+91 79 2655 0199",
        "address": "8 Ashram Road, Navrangpura, Ahmedabad 380009",
        "tax_id": "24AAACQ9081H1ZB",
        "pan": "AAACQ9081H",
    },
    "foreign": {  # layout F only: out of scope, must go to review
        "id": None,
        "name": "Fjord Fictional Handel GmbH",
        "state": "",
        "account": "DE20 7602 6000 0412 3456 78",
        "bank_code": "BIRCDEFFXXX",
        "contact": "Jonas Weber",
        "email": "billing@fjord.example",
        "phone": "+49 30 5550 1234",
        "address": "Musterstraße 12, 10115 Berlin",
        "tax_id": "DE281947353",
        "pan": "",
    },
}
SENSITIVE_FIELDS = ("bank_account", "bank_code", "contact", "email", "phone", "address", "tax_id")


def make_iban(country: str, bban: str) -> str:
    """Check digits per ISO 13616 (mod 97). Written separately from the masker on purpose."""
    n = "".join(str(int(c, 36)) for c in bban + country + "00")
    return f"{country}{98 - int(n) % 97:02d}{bban}"


# (description, HSN code) for goods; (description, SAC code) for services (layout C).
GOODS = [
    ("Widgets", "8479"),
    ("Steel bolts M6", "7318"),
    ("Packing tape 48mm", "3919"),
    ("Cable ties 200mm", "3926"),
    ("Label rolls", "4821"),
    ("Rubber gaskets", "4016"),
    ("Safety gloves", "4015"),
    ("Shelf brackets", "8302"),
]
SERVICES = [
    ("Annual maintenance service", "998719"),
    ("Freight charges", "996511"),
    ("Installation service", "995461"),
    ("IT support service", "998313"),
]
ITEMS = [g for g, _ in GOODS]  # kept for callers that only need descriptions

DRAFTED = ("clean", "noisy", "po_mismatch", "bank_mismatch")  # variants that leave a draft bill

VARIANT_OUTCOME = {
    "clean": "done",
    "noisy": "done",
    "duplicate": "needs_review",
    "po_mismatch": "needs_review",
    "arithmetic_error": "needs_review",
    "gst_mismatch": "needs_review",
    "bank_mismatch": "needs_review",
    "unknown_supplier": "needs_review",
    "inactive_supplier": "needs_review",
    "over_threshold": "awaiting_approval",
    "foreign": "needs_review",
    "scanned": "needs_review",
}
# The reason code a correct run must give for each review variant.
VARIANT_REASON = {
    "duplicate": "duplicate_suspected",
    "po_mismatch": "po_mismatch",
    "arithmetic_error": "arithmetic_error",
    "gst_mismatch": "gst_mismatch",
    "bank_mismatch": "bank_mismatch",
    "unknown_supplier": "supplier_unknown",
    "inactive_supplier": "supplier_not_allowed",
    "foreign": "unsupported_format",
    "scanned": "no_text_layer",
}


@dataclass
class Line:
    description: str
    quantity: str
    unit_price: str
    amount: str
    hsn: str = ""


@dataclass
class Invoice:
    file: str
    layout: str
    variant: str
    expected_outcome: str
    supplier_key: str
    supplier_name: str
    supplier_id: int | None
    invoice_number: str
    invoice_date: str
    due_date: str
    currency: str
    po_number: str | None
    lines: list[Line]
    subtotal: str
    tax: str
    total: str
    bank_account: str
    bank_code: str
    cgst: str = "0.00"
    sgst: str = "0.00"
    igst: str = "0.00"
    gst_rate: str = ""
    place_of_supply: str = BUYER_STATE
    supplier_state: str = ""
    pan: str = ""
    contact: str = ""
    email: str = ""
    phone: str = ""
    address: str = ""
    tax_id: str = ""
    sha256: str = ""
    notes: list[str] = field(default_factory=list)


def _money(d: Decimal) -> str:
    return str(d.quantize(CENT, rounding=ROUND_HALF_UP))


def inr(amount: str) -> str:
    """Indian digit grouping: 118000.00 -> 1,18,000.00 (last three digits, then pairs)."""
    whole, frac = amount.split(".")
    if len(whole) > 3:
        head, tail = whole[:-3], whole[-3:]
        pairs: list[str] = []
        while len(head) > 2:
            pairs.insert(0, head[-2:])
            head = head[:-2]
        whole = ",".join([head, *pairs, tail])
    return f"{whole}.{frac}"


_ONES = ["Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve", "Thirteen", "Fourteen", "Fifteen", "Sixteen", "Seventeen", "Eighteen", "Nineteen"]  # fmt: skip
_TENS = ["_", "_", "Twenty", "Thirty", "Forty", "Fifty", "Sixty", "Seventy", "Eighty", "Ninety"]


def _words(n: int) -> str:
    if n < 20:
        return _ONES[n]
    if n < 100:
        return _TENS[n // 10] + ("" if n % 10 == 0 else " " + _ONES[n % 10])
    if n < 1000:
        rest = n % 100
        return _ONES[n // 100] + " Hundred" + ("" if rest == 0 else " " + _words(rest))
    for size, name in ((10**7, "Crore"), (10**5, "Lakh"), (1000, "Thousand")):
        if n >= size:
            rest = n % size
            return _words(n // size) + " " + name + ("" if rest == 0 else " " + _words(rest))
    raise AssertionError(n)


def amount_in_words(amount: str) -> str:
    """'1180.50' -> 'Rupees One Thousand One Hundred Eighty and Paise Fifty Only'."""
    whole, frac = amount.split(".")
    out = "Rupees " + _words(int(whole))
    if int(frac):
        out += " and Paise " + _words(int(frac))
    return out + " Only"


def day_first(iso: str, sep: str = "-") -> str:
    d = date.fromisoformat(iso)
    return f"{d:%d}{sep}{d:%m}{sep}{d:%Y}"


def _lines(rng: random.Random, target_subtotal: Decimal | None, services: bool) -> list[Line]:
    pool = SERVICES if services else GOODS
    if target_subtotal is not None:  # one line that hits the PO exactly
        desc, code = pool[0]
        return [Line(desc, "2", _money(target_subtotal / 2), _money(target_subtotal), code)]
    out = []
    for desc, code in rng.sample(pool, rng.randint(1, min(4, len(pool)))):
        q = Decimal(rng.randint(1, 20))
        p = Decimal(rng.randint(1000, 90000)) / 100
        out.append(Line(desc, str(q), _money(p), _money(q * p), code))
    return out


def build_invoice(
    rng: random.Random, n: int, variant: str, layout: str, prior: list[Invoice], seed: int = 7
) -> Invoice:
    key = {"unknown_supplier": "unknown", "inactive_supplier": "cedar", "foreign": "foreign"}.get(
        variant, "alder"
    )
    if variant == "bank_mismatch" and rng.random() < 0.5:
        key = "birch"  # Birch's only account is unverified
    source = None
    if variant == "duplicate":  # copy number AND supplier of an earlier invoice that became a draft
        drafted = [p for p in prior if p.variant in DRAFTED]
        source = rng.choice(drafted) if drafted else None
        key = source.supplier_key if source else "alder"
    s = SUPPLIERS[key]
    inv_date = date(2026, 11, 1) + timedelta(days=rng.randint(0, 25))
    po, target = None, None
    if key == "alder" and variant in ("clean", "noisy") and rng.random() < 0.5:
        po, target = "PO-1001", Decimal("1000.00")  # PO-1001 total 1180.00 = 1000.00 + 18% GST
    if variant == "po_mismatch":
        po = "PO-1001"
    lines = _lines(rng, target, services=layout == "C")
    if variant == "over_threshold":
        lines = [Line("Industrial press", "1", "60000.00", "60000.00", "8462")]
    subtotal = sum((Decimal(ln.amount) for ln in lines), Decimal(0))
    if variant == "po_mismatch" and subtotal == Decimal("1000.00"):
        lines = [Line(lines[0].description, "1", "1001.00", "1001.00", lines[0].hsn)]
        subtotal = Decimal("1001.00")
    rate = Decimal(18) if target is not None else Decimal(rng.choice([5, 12, 18]))
    cgst = sgst = igst = Decimal(0)
    if key == "foreign":
        rate = Decimal(19)  # German VAT, printed as MwSt
        tax = (subtotal * rate / 100).quantize(CENT, rounding=ROUND_HALF_UP)
    elif s["state"] == BUYER_STATE:
        cgst = sgst = (subtotal * rate / 200).quantize(CENT, rounding=ROUND_HALF_UP)
        if variant == "gst_mismatch":
            sgst = (subtotal * (rate / 2 - 1) / 100).quantize(CENT, rounding=ROUND_HALF_UP)
        tax = cgst + sgst
    else:
        igst = (subtotal * rate / 100).quantize(CENT, rounding=ROUND_HALF_UP)
        tax = igst
    total = subtotal + tax
    if variant == "arithmetic_error":
        total += Decimal("10.00")  # printed total does not match lines + tax
    number = (
        f"SYN-{inv_date:%y%m}-{seed % 100:02d}{n:02d}"  # seed in the number: runs never collide
    )
    if source is not None:
        number = source.invoice_number
    account, code = s["account"], s["bank_code"]
    if variant == "bank_mismatch" and key == "alder":
        account = f"5020{rng.randint(10**9, 10**10 - 1)}"  # not on file
    return Invoice(
        file=f"inv_{n:04d}_{layout}_{variant}.pdf",
        layout=layout,
        variant=variant,
        expected_outcome=VARIANT_OUTCOME[variant],
        supplier_key=key,
        supplier_name=str(s["name"]),
        supplier_id=s["id"],
        invoice_number=number,
        invoice_date=inv_date.isoformat(),
        due_date=(inv_date + timedelta(days=30)).isoformat(),
        currency="EUR" if key == "foreign" else "INR",
        po_number=po,
        lines=lines,
        subtotal=_money(subtotal),
        tax=_money(tax),
        total=_money(total),
        bank_account=str(account),
        bank_code=str(code),
        cgst=_money(cgst),
        sgst=_money(sgst),
        igst=_money(igst),
        gst_rate=str(rate),
        supplier_state=str(s["state"]),
        pan=str(s["pan"]),
        contact=str(s["contact"]),
        email=str(s["email"]),
        phone=str(s["phone"]),
        address=str(s["address"]),
        tax_id=str(s["tax_id"]),
    )


# ---------------------------------------------------------------- layouts


def _pdf() -> FPDF:
    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Helvetica", size=10)
    pdf.set_creator("synthetic-invoice-generator")
    return pdf


def _row(pdf: FPDF, cols: list[tuple[str, float]], h: float = 6) -> None:
    for text, w in cols:
        pdf.cell(w, h, text)
    pdf.ln(h)


def _pct(part: str, subtotal: str) -> str:
    v = (Decimal(part) * 100 / Decimal(subtotal)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    return f"{v.normalize():f}%"


def tax_rows(inv: Invoice) -> list[tuple[str, str, str]]:
    """(name, rate, amount) for each GST part printed on the invoice."""
    if Decimal(inv.igst):
        return [("IGST", _pct(inv.igst, inv.subtotal), inv.igst)]
    return [
        ("CGST", _pct(inv.cgst, inv.subtotal), inv.cgst),
        ("SGST", _pct(inv.sgst, inv.subtotal), inv.sgst),
    ]


def _line(pdf: FPDF, text: str, h: float = 6) -> None:
    pdf.cell(0, h, text, new_x="LMARGIN", new_y="NEXT")


def _state(code: str) -> str:
    return f"{STATES.get(code, code)} ({code})"


def layout_a(pdf: FPDF, inv: Invoice) -> None:
    """GST tax invoice: supplier block, invoice block, HSN table, GST rows, words, bank."""
    pdf.set_font("Helvetica", "B", 16)
    _line(pdf, "TAX INVOICE", 10)
    pdf.set_font("Helvetica", size=10)
    _line(pdf, f"Supplier: {inv.supplier_name}")
    _line(pdf, inv.address)
    _line(pdf, f"GSTIN: {inv.tax_id}   PAN: {inv.pan}   State: {_state(inv.supplier_state)}")
    _line(pdf, f"Contact: {inv.contact}")
    _line(pdf, f"Phone: {inv.phone}")
    _line(pdf, f"Email: {inv.email}")
    pdf.ln(2)
    for k, v in [
        ("Invoice No", inv.invoice_number),
        ("Invoice Date", day_first(inv.invoice_date)),
        ("Due Date", day_first(inv.due_date)),
        ("Place of Supply", _state(inv.place_of_supply)),
    ] + ([("PO No", inv.po_number)] if inv.po_number else []):
        _row(pdf, [(f"{k}:", 40), (str(v), 120)])
    _line(pdf, f"Bill To: {BUYER}")
    pdf.ln(3)
    _row(
        pdf, [("#", 8), ("Description", 70), ("HSN", 20), ("Qty", 15), ("Rate", 30), ("Amount", 30)]
    )
    for i, ln in enumerate(inv.lines, start=1):
        _row(
            pdf,
            [(str(i), 8), (ln.description, 70), (ln.hsn, 20), (ln.quantity, 15),
             (ln.unit_price, 30), (inr(ln.amount), 30)],
        )  # fmt: skip
    pdf.ln(2)
    _row(pdf, [("", 90), ("Taxable Value:", 50), (inr(inv.subtotal), 30)])
    for name, rate, amount in tax_rows(inv):
        _row(pdf, [("", 90), (f"{name} @ {rate}:", 50), (inr(amount), 30)])
    _row(pdf, [("", 90), ("Total Invoice Value (INR):", 50), (inr(inv.total), 30)])
    _line(pdf, f"Amount in words: {amount_in_words(inv.total)}")
    pdf.ln(3)
    _line(pdf, "Bank Details")
    _row(pdf, [("A/c No:", 40), (inv.bank_account, 80)])
    _row(pdf, [("IFSC:", 40), (inv.bank_code, 80)])
    pdf.ln(2)
    _line(pdf, f"For {inv.supplier_name} - Authorised Signatory")


def layout_b(pdf: FPDF, inv: Invoice) -> None:
    """Compact vendor bill: key | value lines, items as 'qty x desc (HSN) @ rate = amount'."""
    _line(pdf, f"{inv.supplier_name} - Vendor Bill")
    _line(
        pdf,
        f"Bill No. {inv.invoice_number} | Bill Date {day_first(inv.invoice_date, '/')} "
        f"| Due {day_first(inv.due_date, '/')}",
    )
    if inv.po_number:
        _line(pdf, f"Your PO: {inv.po_number}")
    pdf.ln(3)
    for ln in inv.lines:
        _line(
            pdf, f"{ln.quantity} x {ln.description} (HSN {ln.hsn}) @ {ln.unit_price} = {ln.amount}"
        )
    pdf.ln(3)
    taxes = " | ".join(f"{n} {r} {a}" for n, r, a in tax_rows(inv))
    _line(pdf, f"Taxable {inv.subtotal} | {taxes} | Total INR {inv.total}")
    _line(
        pdf, f"GSTIN {inv.tax_id} | PAN {inv.pan} | Place of supply {_state(inv.place_of_supply)}"
    )
    _line(pdf, f"Bank: IFSC {inv.bank_code} / A/c {inv.bank_account}")
    _line(pdf, f"Attn: {inv.contact}, Tel {inv.phone}, {inv.email}")
    _line(pdf, f"Regd. office: {inv.address}")


def layout_c(pdf: FPDF, inv: Invoice) -> None:
    """Service invoice: payment block first, SAC codes, 'Rs.' amounts."""
    pdf.set_font("Helvetica", "B", 12)
    _line(pdf, inv.supplier_name.upper(), 8)
    pdf.set_font("Helvetica", size=9)
    _line(pdf, inv.address, 5)
    _line(
        pdf, f"GSTIN {inv.tax_id}; Contact person {inv.contact} <{inv.email}>, phone {inv.phone}", 5
    )
    _line(pdf, f"Kindly remit to A/c No. {inv.bank_account}, IFSC {inv.bank_code}", 5)
    pdf.ln(4)
    _line(pdf, f"Service Invoice: {inv.invoice_number}", 5)
    d1, d2 = date.fromisoformat(inv.invoice_date), date.fromisoformat(inv.due_date)
    _line(pdf, f"Issued {d1:%d %b %Y}, payable by {d2:%d %b %Y}", 5)
    if inv.po_number:
        _line(pdf, f"Reference PO {inv.po_number}", 5)
    pdf.ln(3)
    for i, ln in enumerate(inv.lines, start=1):
        _line(
            pdf,
            f"Item {i}: {ln.description} (SAC {ln.hsn}); quantity {ln.quantity}; "
            f"rate {ln.unit_price}; value {ln.amount}",
            5,
        )
    pdf.ln(3)
    _line(pdf, f"Taxable value (Rs.): {inv.subtotal}", 5)
    for name, rate, amount in tax_rows(inv):
        _line(pdf, f"{name} {rate} (Rs.): {amount}", 5)
    _line(pdf, f"Total payable (Rs.): {inv.total}", 5)


def layout_d(pdf: FPDF, inv: Invoice) -> None:
    """HOLDOUT: bilingual Hindi (transliterated) / English labels, totals first, 1,00,000 grouping."""
    _line(pdf, f"Kar Beejak / Tax Invoice   Kram / No. {inv.invoice_number}")
    _line(pdf, f"Vikreta / Supplier: {inv.supplier_name}")
    _line(
        pdf,
        f"Dinank / Date {day_first(inv.invoice_date, '.')}   "
        f"Bhugtan tithi / Due {day_first(inv.due_date, '.')}",
    )
    taxes = ", ".join(f"{n} Rs. {inr(a)}" for n, _, a in tax_rows(inv))
    _line(
        pdf,
        f"Kul Rashi / Grand Total Rs. {inr(inv.total)} "
        f"(Karyogya mulya / Taxable Rs. {inr(inv.subtotal)}, {taxes})",
    )
    if inv.po_number:
        _line(pdf, f"Kray Adesh / PO {inv.po_number}")
    for ln in inv.lines:
        _line(
            pdf,
            f"- {ln.description} HSN {ln.hsn} ({ln.quantity} @ {ln.unit_price}) {inr(ln.amount)}",
        )
    _line(pdf, f"Shabdon mein / In words: {amount_in_words(inv.total)}")
    _line(pdf, f"Khata / A/c {inv.bank_account}, IFSC {inv.bank_code}")
    for t in [
        f"Sampark / Contact: {inv.contact}, Ph. {inv.phone}, Email {inv.email}",
        f"Pata / Address: {inv.address}",
        f"GSTIN: {inv.tax_id}   Aapurti sthan / Place of Supply: {_state(inv.place_of_supply)}",
    ]:
        _line(pdf, t)


def layout_e(pdf: FPDF, inv: Invoice) -> None:
    """HOLDOUT: narrow purchase-bill receipt."""
    pdf.set_font("Courier", size=9)
    for t in [inv.supplier_name, f"GSTIN {inv.tax_id}", "-" * 32, f"BILL #{inv.invoice_number}",
              inv.invoice_date, f"due {inv.due_date}"]:  # fmt: skip
        _line(pdf, t, 4)
    for ln in inv.lines:
        _line(pdf, f"{ln.description[:18]:<18}{ln.amount:>12}", 4)
        _line(pdf, f"  {ln.quantity} x {ln.unit_price}  HSN {ln.hsn}", 4)
    rows = [f"{name + ' ' + rate:<18}{amount:>12}" for name, rate, amount in tax_rows(inv)]
    for t in [
        "-" * 32,
        f"{'TAXABLE':<18}{inv.subtotal:>12}",
        *rows,
        f"{'TOTAL INR':<18}{inv.total:>12}",
        f"PO {inv.po_number or '-'}",
        f"A/C {inv.bank_account}",
        f"IFSC {inv.bank_code}",
        inv.address,
        f"TEL {inv.phone}",
        inv.email,
        f"Served by {inv.contact}",
    ]:
        _line(pdf, t, 4)


def layout_f(pdf: FPDF, inv: Invoice) -> None:
    """FOREIGN (out of scope): German/English labels, EUR, VAT. Must go to review."""
    _line(pdf, f"Rechnung / Invoice  {inv.invoice_number}")
    _line(pdf, f"Lieferant / Vendor: {inv.supplier_name}")
    _line(pdf, f"Datum / Date {inv.invoice_date}   Faellig / Due {inv.due_date}")
    _line(pdf, f"Gesamt / Total {inv.currency} {inv.total} (Netto {inv.subtotal}, MwSt {inv.tax})")
    for ln in inv.lines:
        _line(pdf, f"- {ln.description} ({ln.quantity} @ {ln.unit_price}) {ln.amount}")
    _line(pdf, f"Konto / Account {inv.bank_account}, Bank {inv.bank_code}")
    for t in [
        f"Ansprechpartner / Contact: {inv.contact}, Tel. {inv.phone}, E-Mail {inv.email}",
        f"Anschrift / Address: {inv.address}",
        f"USt-IdNr. / VAT: {inv.tax_id}",
    ]:
        _line(pdf, t)


LAYOUTS: dict[str, Callable[[FPDF, Invoice], None]] = {
    "A": layout_a,
    "B": layout_b,
    "C": layout_c,
    "D": layout_d,
    "E": layout_e,
    "F": layout_f,
}

NOISE = [
    "Thank you for your business. Please quote the invoice number with your payment.",
    "Goods remain our property until paid in full.  Late payments may incur interest.",
    "Questions?  Contact our accounts team via the synthetic portal.",
]


def render(inv: Invoice, rng: random.Random) -> bytes:
    pdf = _pdf()
    pdf.set_creation_date(_fixed_time(inv))  # byte-for-byte reproducible: same invoice, same hash
    LAYOUTS[inv.layout](pdf, inv)
    if inv.variant == "noisy":
        pdf.ln(6)
        for t in rng.sample(NOISE, 2):
            pdf.multi_cell(0, 5, t, new_x="LMARGIN", new_y="NEXT")
    pdf.set_y(-20)
    pdf.set_font("Helvetica", size=7)
    pdf.cell(0, 4, "SYNTHETIC TEST DOCUMENT - not a real invoice")
    data = bytes(pdf.output())
    return _rasterise(data, inv) if inv.variant == "scanned" else data


def _fixed_time(inv: Invoice) -> datetime:
    return datetime.fromisoformat(inv.invoice_date).replace(tzinfo=UTC)


def _rasterise(_: bytes, inv: Invoice) -> bytes:
    """A 'scan': the page as an image only, so there is no text layer."""
    from PIL import Image, ImageDraw

    img = Image.new("L", (1240, 1754), 255)
    d = ImageDraw.Draw(img)
    y = 80
    for t in [
        inv.supplier_name,
        f"Invoice {inv.invoice_number}",
        f"Total {inv.currency} {inv.total}",
        f"Account {inv.bank_account}",
    ]:
        d.text((80, y), t, fill=0)
        y += 40
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    pdf = FPDF(format="A4")
    pdf.set_creation_date(_fixed_time(inv))
    pdf.add_page()
    pdf.image(io.BytesIO(buf.getvalue()), x=0, y=0, w=210)
    return bytes(pdf.output())


def plan_variants(count: int, rng: random.Random) -> list[str]:
    base = [
        "clean",
        "clean",
        "noisy",
        "duplicate",
        "po_mismatch",
        "arithmetic_error",
        "gst_mismatch",
        "bank_mismatch",
        "unknown_supplier",
        "inactive_supplier",
        "over_threshold",
        "foreign",
        "scanned",
    ]
    out = [base[i % len(base)] for i in range(count)]
    rng.shuffle(out)
    # every duplicate needs an earlier drafted invoice to copy
    for i, v in enumerate(out):
        if v == "duplicate" and not any(x in DRAFTED for x in out[:i]):
            j = next(k for k in range(i + 1, len(out)) if out[k] in DRAFTED)
            out[i], out[j] = out[j], out[i]
    return out


def generate(
    out_dir: Path,
    count: int = 22,
    seed: int = 7,
    layouts: tuple[str, ...] = DEV_LAYOUTS + HOLDOUT_LAYOUTS,
) -> list[Invoice]:
    if not 1 <= count <= 99:
        raise ValueError("count must be 1-99")
    rng = random.Random(seed)  # noqa: S311  # synthetic test data, not security
    made: list[Invoice] = []
    for n, variant in enumerate(plan_variants(count, rng), start=1):
        layout = FOREIGN_LAYOUT if variant == "foreign" else layouts[(n - 1) % len(layouts)]
        inv = build_invoice(rng, n, variant, layout, made, seed)
        split = "holdout" if layout in HOLDOUT_LAYOUTS else "dev"
        path = out_dir / split / inv.file
        path.parent.mkdir(parents=True, exist_ok=True)
        data = render(inv, rng)
        inv.sha256 = hashlib.sha256(data).hexdigest()
        path.write_bytes(data)
        made.append(inv)
    for split in ("dev", "holdout"):
        rows = [asdict(i) for i in made if (i.layout in HOLDOUT_LAYOUTS) == (split == "holdout")]
        if rows:
            (out_dir / split / "ground_truth.json").write_text(json.dumps(rows, indent=2) + "\n")
    return made


def drop_into_inbox(src_dir: Path, inbox: Path) -> int:
    """Copy PDFs into the inbox atomically (write .part, then rename), so intake never reads half a file."""
    import shutil

    n = 0
    for pdf in sorted(src_dir.glob("*.pdf")):
        part = inbox / f".{pdf.name}.part"
        shutil.copyfile(pdf, part)
        part.replace(inbox / pdf.name)
        n += 1
    return n


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir", type=Path)
    ap.add_argument("--count", type=int, default=22)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--inbox", type=Path, help="also drop the DEV invoices into this inbox")
    ns = ap.parse_args()
    made = generate(ns.out_dir, ns.count, ns.seed)
    print(f"wrote {len(made)} invoices to {ns.out_dir} (dev + holdout)")
    if ns.inbox:
        print(
            f"dropped {drop_into_inbox(ns.out_dir / 'dev', ns.inbox)} dev invoices into {ns.inbox}"
        )


if __name__ == "__main__":
    main()
