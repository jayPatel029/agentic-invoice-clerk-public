"""Labelled synthetic set for measuring masking recall (M5). All values are fictional.

Each document is a random mix of snippets. Every sensitive value in a snippet is labelled
with its kind, its exact position and a format id, so recall can be reported per kind and
per format. Ordinary invoice lines (amounts, dates, invoice numbers, company names) are
mixed in to measure false positives.

Formats include hard cases on purpose (names with particles, unlabelled names, short
account numbers, dotted phone numbers, PO boxes). A recall report that only contains easy
cases says nothing. The masker rules were written by the same author as this set, so
results on it are optimistic; that bias is stated with the results.
"""

import random
from collections.abc import Callable
from dataclasses import dataclass, field

FIRST = ["Aoife", "Jonas", "Priya", "Rahul", "Sanne", "Lukas", "Meera", "Tom", "Ines", "Kavya",
         "Jürgen", "Anne-Marie", "Sean", "Elif", "Arjun", "Clara"]  # fmt: skip
LAST = ["Brennan", "Weber", "Raman", "Mehta", "Bakker", "Fischer", "Nair", "Hughes", "Costa",
        "Iyer", "Müller", "Dubois", "O'Brien", "Kaya", "Sharma", "Hoffmann"]  # fmt: skip
PARTICLE = ["de Vries", "van der Berg", "da Silva", "von Hahn"]
STREET_EN = ["Harbour Road", "Mill Lane", "Station Road", "Park Avenue", "Canal Street",
             "Lakeview Road", "Church Lane", "Kings Way"]  # fmt: skip
STREET_DE = ["Musterstraße", "Hauptstraße", "Bahnhofstraße", "Lindenweg", "Gartenallee"]
CITY = [("Leeds", "LS1 4AB"), ("Pune", "411001"), ("Berlin", "10115"), ("Dublin", "D02 X285"),
        ("Bengaluru", "560001"), ("Munich", "80331"), ("Amsterdam", "1012 AB")]  # fmt: skip
COMPANIES = [
    "Alder Synthetic Supplies Ltd",
    "Birch Fictional Parts GmbH",
    "Quartz Imaginary Holdings",
]
IBAN_SPEC = {"DE": "8n10n", "GB": "4a6n8n", "NL": "4a10n", "FR": "5n5n11c2n", "ES": "4n4n2n10n",
             "IT": "1a5n5n12c", "IE": "4a6n8n"}  # fmt: skip
B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


@dataclass
class Label:
    kind: str
    start: int
    end: int
    fmt: str


@dataclass
class Doc:
    text: str
    labels: list[Label] = field(default_factory=list)


# ------------------------------------------------------------------ fictional values


def _chars(rng: random.Random, spec: str) -> str:
    out, num = [], ""
    for ch in spec:
        if ch.isdigit():
            num += ch
            continue
        n, num = int(num), ""
        pool = {"n": "0123456789", "a": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "c": B36}[ch]
        out.append("".join(rng.choice(pool) for _ in range(n)))
    return "".join(out)


def iban(rng: random.Random, country: str | None = None) -> str:
    cc = country or rng.choice(list(IBAN_SPEC))
    bban = _chars(rng, IBAN_SPEC[cc])
    n = "".join(str(int(c, 36)) for c in bban + cc + "00")
    return f"{cc}{98 - int(n) % 97:02d}{bban}"


def grouped(s: str) -> str:
    return " ".join(s[i : i + 4] for i in range(0, len(s), 4))


def gstin(rng: random.Random) -> str:
    p = f"{rng.randint(10, 37)}{_chars(rng, '5a4n1a')}{rng.choice('123456789')}Z"
    total = 0
    for i, c in enumerate(p):
        x = B36.index(c) * (2 if i % 2 else 1)
        total += x // 36 + x % 36
    return p + B36[(36 - total % 36) % 36]


def ustid(rng: random.Random) -> str:
    d8 = "".join(rng.choice("0123456789") for _ in range(8))
    product = 10
    for d in d8:
        s = (int(d) + product) % 10 or 10
        product = (2 * s) % 11
    c = 11 - product
    return f"DE{d8}{0 if c == 10 else c}"


def name(rng: random.Random) -> str:
    return f"{rng.choice(FIRST)} {rng.choice(LAST)}"


def digits(rng: random.Random, n: int) -> str:
    return str(rng.randint(1, 9)) + "".join(rng.choice("0123456789") for _ in range(n - 1))


# ------------------------------------------------------------------ snippets
# A snippet is a template with {v} for the value, plus kind and format id.

Snip = tuple[str, str, str, Callable[[random.Random], str]]  # template, kind, fmt, value

SNIPPETS: list[Snip] = [
    ("IBAN: {v}", "IBAN", "iban_labelled_grouped", lambda r: grouped(iban(r))),
    ("Please pay to {v} within 30 days.", "IBAN", "iban_sentence_compact", iban),
    ("Bank details: {v}", "IBAN", "iban_lowercase", lambda r: iban(r).lower()),
    ("A/c No: {v}", "BANK_ACCT", "acct_labelled", lambda r: digits(r, r.randint(9, 18))),
    ("Account number {v}", "BANK_ACCT", "acct_labelled_grouped",
     lambda r: " ".join(digits(r, 4) for _ in range(3))),
    ("Ref {v} quoted on remittance", "BANK_ACCT", "acct_unlabelled_long", lambda r: digits(r, 14)),
    ("Credit {v} at our branch", "BANK_ACCT", "acct_unlabelled_short", lambda r: digits(r, 10)),
    ("Acct {v}", "BANK_ACCT", "acct_dashed", lambda r: f"{digits(r, 4)}-{digits(r, 4)}-{digits(r, 4)}"),
    ("IFSC: {v}", "BANK_CODE", "ifsc_labelled", lambda r: _chars(r, "4a") + "0" + _chars(r, "6n")),
    ("branch {v}", "BANK_CODE", "ifsc_unlabelled", lambda r: _chars(r, "4a") + "0" + _chars(r, "6n")),
    ("BIC: {v}", "BANK_CODE", "bic_labelled", lambda r: _chars(r, "4a") + r.choice(["DE", "GB", "NL"]) + _chars(r, "2a3a")),
    ("SWIFT {v}", "BANK_CODE", "bic8_labelled", lambda r: _chars(r, "4a") + r.choice(["DE", "FR"]) + _chars(r, "2a")),
    ("routing via {v}", "BANK_CODE", "bic11_unlabelled", lambda r: _chars(r, "4a") + "DE" + _chars(r, "2a") + "XXX"),
    ("BLZ {v}", "BANK_CODE", "blz_spaced", lambda r: f"{digits(r, 3)} {digits(r, 3)} {digits(r, 2)}"),
    ("GSTIN {v}", "TAX_ID", "gstin", gstin),
    ("PAN: {v}", "TAX_ID", "pan", lambda r: _chars(r, "3a") + r.choice("CPHF") + _chars(r, "1a4n1a")),
    ("USt-IdNr. {v}", "TAX_ID", "de_vat", ustid),
    ("VAT ID: {v}", "TAX_ID", "eu_vat_labelled", lambda r: r.choice(["FR", "NL", "IE"]) + digits(r, 9) + "B01"),
    ("VAT reg {v}", "TAX_ID", "uk_vat_spaced", lambda r: f"GB {digits(r, 3)} {digits(r, 4)} {digits(r, 2)}"),
    ("Email: {v}", "EMAIL", "email_labelled", lambda r: f"{r.choice(FIRST).lower()}.{r.choice(['ap', 'billing'])}@{r.choice(['alder', 'birch'])}.example"),
    ("write to {v} for copies", "EMAIL", "email_upper", lambda r: f"ACCOUNTS@{r.choice(['QUARTZ', 'CEDAR'])}.EXAMPLE"),
    ("cc: {v}", "EMAIL", "email_plus_sub", lambda r: f"inv+{digits(r, 3)}@mail.{r.choice(['alder', 'fir'])}.example"),
    ("Tel {v}", "PHONE", "phone_uk_intl", lambda r: f"+44 20 7946 0{digits(r, 3)}"),
    ("Phone: {v}", "PHONE", "phone_uk_paren", lambda r: f"(020) 7946 0{digits(r, 3)}"),
    ("Mobile {v}", "PHONE", "phone_in_intl", lambda r: f"+91 9{digits(r, 4)} {digits(r, 5)}"),
    ("call {v} anytime", "PHONE", "phone_in_unlabelled", lambda r: "9" + digits(r, 9)),
    ("Fax {v}", "PHONE", "phone_de_zero", lambda r: f"+49 (0)30 {digits(r, 7)}"),
    ("hotline {v}", "PHONE", "phone_dotted", lambda r: f"020.7946.0{digits(r, 3)}"),
    ("Attn: {v}", "PERSON", "person_attn", name),
    ("Contact person: {v}", "PERSON", "person_contact", name),
    ("Dear Ms {v},", "PERSON", "person_salutation", lambda r: r.choice(LAST)),
    ("Kind regards,\n{v}", "PERSON", "person_signature", name),
    ("Prepared by {v}", "PERSON", "person_prepared", name),
    ("Attn: {v}", "PERSON", "person_particle", lambda r: f"{r.choice(FIRST)} {r.choice(PARTICLE)}"),
    ("Please ask {v} about this order.", "PERSON", "person_unlabelled", name),
    ("Contact: {v}", "PERSON", "person_single_word", lambda r: r.choice(FIRST)),
    ("Address: {v}", "ADDRESS", "addr_labelled",
     lambda r: f"{r.randint(1, 99)} {r.choice(STREET_EN)}, {' '.join(r.choice(CITY))}"),
    ("{v}", "ADDRESS", "addr_street_en_unlabelled",
     lambda r: f"{r.randint(1, 99)} {r.choice(STREET_EN)}, {r.choice(CITY)[0]}"),
    ("{v}", "ADDRESS", "addr_street_de_unlabelled",
     lambda r: f"{r.choice(STREET_DE)} {r.randint(1, 99)}, {r.choice(CITY)[1]} {r.choice(CITY)[0]}"),
    ("Anschrift: {v}", "ADDRESS", "addr_anschrift",
     lambda r: f"{r.choice(STREET_DE)} {r.randint(1, 99)}, {r.choice(CITY)[1]} Berlin"),
    ("Ship to: {v}", "ADDRESS", "addr_flat_india",
     lambda r: f"Flat {r.randint(1, 20)}B, Sai Residency, Bengaluru {r.choice(['560001', '560034'])}"),
    ("Remit to {v}", "ADDRESS", "addr_po_box", lambda r: f"PO Box {r.randint(100, 9999)}, {r.choice(CITY)[0]}"),
]  # fmt: skip

FILLER = [
    lambda r: f"Invoice number: SYN-{r.randint(2601, 2612)}-{r.randint(1000, 9999)}",
    lambda r: f"Subtotal: {r.randint(10, 99999)}.{r.randint(10, 99)}  Tax: {r.randint(1, 9999)}.{r.randint(10, 99)}",
    lambda r: f"Invoice date: 2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}   Due date: 2026-12-{r.randint(1, 28):02d}",
    lambda r: f"Supplier: {r.choice(COMPANIES)}",
    lambda r: f"PO number: PO-{r.randint(1000, 9999)}",
    lambda r: f"{r.randint(1, 50)} x Cable ties @ {r.randint(1, 90)}.{r.randint(10, 99)} = {r.randint(10, 999)}.{r.randint(10, 99)}",
    lambda r: "Thank you for your business. Payment terms: 30 days net.",
    lambda r: f"Total EUR {r.randint(100, 99999)}.{r.randint(10, 99)} (incl. VAT 21%)",
]  # fmt: skip


def make_doc(rng: random.Random) -> Doc:
    doc = Doc("")
    parts: list[str] = []
    pos = 0
    items: list[Snip | Callable[[random.Random], str]] = [
        *rng.sample(SNIPPETS, rng.randint(5, 9)),
        *rng.sample(FILLER, rng.randint(2, 4)),
    ]
    rng.shuffle(items)
    for item in items:
        if callable(item):
            line = item(rng)
        else:
            template, kind, fmt, make = item
            value = make(rng)
            before, after = template.split("{v}")
            start = pos + len(before)
            doc.labels.append(Label(kind, start, start + len(value), fmt))
            line = before + value + after
        parts.append(line)
        pos += len(line) + 1  # newline
    doc.text = "\n".join(parts)
    return doc


def generate(count: int = 300, seed: int = 5) -> list[Doc]:
    rng = random.Random(seed)  # noqa: S311  # synthetic test data, not secrets
    return [make_doc(rng) for _ in range(count)]
