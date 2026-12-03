"""Indian development set for masking (M5b, D-054, D-057). All values are fictional.

Like labelled.py, but for Indian invoices: GSTIN, PAN, TAN, IFSC, Indian account numbers,
UPI IDs, +91 mobiles and STD landlines, addresses with PIN codes, Indian names. The rules
are tuned on this set, so its numbers are optimistic. The honest number comes from the
independent Indian holdout (india_holdout.py), which is never used for tuning.
"""

import random
from collections.abc import Callable

from data_gen.masking.labelled import Doc, Label, _chars, digits, gstin

FIRST = ["Rohan", "Ananya", "Priya", "Vikram", "Sneha", "Arjun", "Kavya", "Rahul", "Meera",
         "Suresh", "Lakshmi", "Imran", "Gurpreet", "Fatima", "Venkatesh", "Pooja", "Aditya",
         "Divya", "Karthik", "Neha"]  # fmt: skip
LAST = ["Kulkarni", "Rao", "Sharma", "Iyer", "Patel", "Reddy", "Nair", "Gupta", "Deshmukh",
        "Menon", "Khan", "Singh", "Chatterjee", "Joshi", "Pillai", "Banerjee", "Mehta",
        "Agarwal", "Krishnan", "Bhat"]  # fmt: skip
TITLE = ["Mr.", "Ms.", "Mrs.", "Shri", "Smt.", "Dr."]
CITY_PIN = [("Mumbai", "400093"), ("Pune", "411001"), ("Bengaluru", "560058"), ("Chennai", "600032"),
            ("Hyderabad", "500081"), ("Ahmedabad", "380009"), ("New Delhi", "110020"),
            ("Kolkata", "700091"), ("Jaipur", "302017"), ("Kochi", "682030")]  # fmt: skip
STATE = ["Maharashtra", "Karnataka", "Tamil Nadu", "Telangana", "Gujarat", "Delhi", "West Bengal",
         "Rajasthan", "Kerala"]  # fmt: skip
AREA = ["Andheri East", "Peenya Industrial Area", "Guindy", "HITEC City", "Navrangpura", "Okhla Phase II",
        "Salt Lake Sector V", "Malviya Nagar", "Kakkanad", "Hinjewadi Phase 1"]  # fmt: skip
ESTATE = ["Laxmi Industrial Estate", "Shree Ganesh Complex", "Sai Plaza", "Tech Park Tower B",
          "Krishna Chambers", "Sunrise Business Centre"]  # fmt: skip
ROAD = [
    "MG Road",
    "Link Road",
    "Station Road",
    "Ring Road",
    "Nehru Marg",
    "Old Airport Road",
    "100 Feet Road",
]
BANK4 = ["ALDB", "BRCH", "CEDR", "QRTZ", "SYNB", "FICT", "DEMO"]  # made-up bank prefixes
UPI_HANDLE = ["okaxis", "oksbi", "ybl", "paytm", "okhdfcbank", "ibl", "upi"]
COMPANIES = ["Alder Synthetic Supplies Ltd", "Birch Fictional Parts Pvt Ltd", "Tarang Textiles Pvt Ltd",
             "Shakti Steel Traders", "Nimbus Office Solutions LLP"]  # fmt: skip


def name(r: random.Random) -> str:
    return f"{r.choice(FIRST)} {r.choice(LAST)}"


def pan(r: random.Random, kind: str = "C") -> str:
    return _chars(r, "3a") + kind + _chars(r, "1a4n1a")


def ifsc(r: random.Random) -> str:
    return r.choice(BANK4) + "0" + _chars(r, "6n")


def mobile(r: random.Random) -> str:
    return r.choice("6789") + digits(r, 9)


def address(r: random.Random) -> str:
    city, pin = r.choice(CITY_PIN)
    return f"{r.randint(1, 120)}, {r.choice(ESTATE)}, {r.choice(AREA)}, {city} {pin}"


Snip = tuple[str, str, str, Callable[[random.Random], str]]  # template, kind, fmt, value

SNIPPETS: list[Snip] = [
    # bank accounts and codes
    ("A/c No: {v}", "BANK_ACCT", "acct_ac_no", lambda r: digits(r, r.randint(9, 18))),
    ("Account Number: {v}", "BANK_ACCT", "acct_number", lambda r: digits(r, r.choice([11, 14, 15, 16]))),
    ("Bank A/c No. {v}", "BANK_ACCT", "acct_bank_ac", lambda r: digits(r, 14)),
    ("Current Account {v} with our bank", "BANK_ACCT", "acct_current", lambda r: digits(r, 12)),
    ("Kindly transfer to {v}", "BANK_ACCT", "acct_unlabelled", lambda r: digits(r, 15)),
    ("A/c: {v}", "BANK_ACCT", "acct_spaced", lambda r: f"{digits(r, 4)} {digits(r, 4)} {digits(r, 4)} {digits(r, 2)}"),
    ("IFSC: {v}", "BANK_CODE", "ifsc_labelled", ifsc),
    ("IFSC Code - {v}", "BANK_CODE", "ifsc_dash", ifsc),
    ("Branch code {v}", "BANK_CODE", "ifsc_branch", ifsc),
    ("MICR: {v}", "BANK_CODE", "micr", lambda r: digits(r, 9)),
    ("UPI: {v}", "UPI", "upi_labelled", lambda r: f"{r.choice(FIRST).lower()}.{r.choice(LAST).lower()}@{r.choice(UPI_HANDLE)}"),
    ("Pay via UPI to {v} or bank transfer", "UPI", "upi_sentence", lambda r: f"{mobile(r)}@{r.choice(UPI_HANDLE)}"),
    ("VPA {v}", "UPI", "upi_vpa", lambda r: f"{r.choice(['alder', 'birch', 'tarang'])}{r.randint(1, 99)}@{r.choice(UPI_HANDLE)}"),
    # tax identifiers
    ("GSTIN: {v}", "TAX_ID", "gstin_labelled", gstin),
    ("GSTIN/UIN {v}", "TAX_ID", "gstin_uin", gstin),
    ("GST No. {v}", "TAX_ID", "gstin_gst_no", gstin),
    ("Our GST registration {v} applies", "TAX_ID", "gstin_sentence", gstin),
    ("PAN: {v}", "TAX_ID", "pan_company", pan),
    ("PAN No. {v}", "TAX_ID", "pan_person", lambda r: pan(r, "P")),
    ("Income tax PAN {v}", "TAX_ID", "pan_firm", lambda r: pan(r, "F")),
    ("TAN: {v}", "TAX_ID", "tan", lambda r: _chars(r, "4a5n1a")),
    ("CIN: {v}", "TAX_ID", "cin",
     lambda r: f"U{digits(r, 5)}{r.choice(['MH', 'KA', 'TN', 'DL'])}{r.randint(2005, 2022)}PTC{digits(r, 6)}"),
    # contact details
    ("Email: {v}", "EMAIL", "email_labelled", lambda r: f"{r.choice(['accounts', 'ap', 'billing'])}@{r.choice(['alder', 'tarang', 'shakti'])}.example"),
    ("E-mail ID - {v}", "EMAIL", "email_dash", lambda r: f"{r.choice(FIRST).lower()}.{r.choice(LAST).lower()}@mail.example"),
    ("write to {v}", "EMAIL", "email_upper", lambda r: f"ACCOUNTS@{r.choice(['NIMBUS', 'SHAKTI'])}.EXAMPLE"),
    ("Mobile: {v}", "PHONE", "mobile_plain", mobile),
    ("Mob. {v}", "PHONE", "mobile_spaced", lambda r: f"{r.choice('6789')}{digits(r, 4)} {digits(r, 5)}"),
    ("Ph: {v}", "PHONE", "mobile_intl", lambda r: f"+91 {r.choice('6789')}{digits(r, 4)} {digits(r, 5)}"),
    ("WhatsApp {v}", "PHONE", "mobile_intl_dash", lambda r: f"+91-{r.choice('6789')}{digits(r, 4)}-{digits(r, 5)}"),
    ("Tel: {v}", "PHONE", "landline_std", lambda r: f"0{r.choice(['22', '80', '44', '40'])}-{digits(r, 8)}"),
    ("Office {v}", "PHONE", "landline_spaced", lambda r: f"0{r.choice(['22', '80'])} {digits(r, 4)} {digits(r, 4)}"),
    ("call us on {v}", "PHONE", "landline_intl", lambda r: f"+91 {r.choice(['22', '80', '44'])} {digits(r, 4)} {digits(r, 4)}"),
    ("Helpline {v}", "PHONE", "mobile_unlabelled", lambda r: f"0{mobile(r)}"),
    # people
    ("Contact Person: {v}", "PERSON", "person_contact", name),
    ("Attn: {v}", "PERSON", "person_attn", name),
    ("Kind Attention: {v}", "PERSON", "person_kind_attention", name),
    ("Prepared by {v}", "PERSON", "person_prepared", name),
    ("Authorised Signatory: {v}", "PERSON", "person_signatory", name),
    ("{v}\nAuthorised Signatory", "PERSON", "person_above_signatory", name),
    ("Proprietor: {v}", "PERSON", "person_proprietor", name),
    # Titles are not sensitive: only the name is labelled.
    ("Dear Ms. {v},", "PERSON", "person_dear_ms", lambda r: r.choice(LAST)),
    ("Dear Shri {v},", "PERSON", "person_dear_shri", lambda r: r.choice(LAST)),
    ("Contact: Mr. {v}", "PERSON", "person_titled_mr", name),
    ("Contact: Smt. {v}", "PERSON", "person_titled_smt", name),
    ("Contact: {v}", "PERSON", "person_caps", lambda r: name(r).upper()),
    ("Contact: {v}", "PERSON", "person_initial", lambda r: f"{r.choice(FIRST)} {_chars(r, '1a')}. {r.choice(LAST)}"),
    ("Regards,\n{v}", "PERSON", "person_regards", name),
    ("Please contact {v} for queries.", "PERSON", "person_unlabelled", name),
    # addresses
    ("Address: {v}", "ADDRESS", "addr_labelled", address),
    ("Regd. Office: {v}", "ADDRESS", "addr_regd_office", address),
    ("Ship to: {v}", "ADDRESS", "addr_ship_to", address),
    ("{v}", "ADDRESS", "addr_unlabelled", address),
    ("{v}", "ADDRESS", "addr_plot",
     lambda r: f"Plot No. {r.randint(1, 300)}, Sector {r.randint(1, 60)}, {r.choice(AREA)}, {r.choice(CITY_PIN)[0]} - {r.choice(CITY_PIN)[1]}"),
    ("{v}", "ADDRESS", "addr_road_state",
     lambda r: f"{r.randint(1, 99)}/{r.randint(1, 9)}, {r.choice(ROAD)}, {r.choice(CITY_PIN)[0]}, {r.choice(STATE)} {r.choice(CITY_PIN)[1]}"),
    ("{v}", "ADDRESS", "addr_near",
     lambda r: f"Shop {r.randint(1, 40)}, Near {r.choice(['Bus Stand', 'Railway Station', 'City Mall'])}, {r.choice(AREA)}, {r.choice(CITY_PIN)[0]} {r.choice(CITY_PIN)[1]}"),
    ("{v}", "ADDRESS", "addr_floor",
     lambda r: f"{r.choice(['2nd', '3rd', '4th'])} Floor, {r.choice(ESTATE)}, {r.choice(ROAD)}, {r.choice(CITY_PIN)[0]} {r.choice(CITY_PIN)[1]}"),
    ("Remit to {v}", "ADDRESS", "addr_po_box", lambda r: f"Post Box No. {r.randint(100, 9999)}, {r.choice(CITY_PIN)[0]} {r.choice(CITY_PIN)[1]}"),
]  # fmt: skip

FILLER = [
    lambda r: f"Invoice No: SYN-{r.randint(2601, 2612)}-{r.randint(1000, 9999)}",
    lambda r: f"Taxable Value: {r.randint(1, 9)},{r.randint(10, 99)},{r.randint(100, 999)}.{r.randint(10, 99)}",
    lambda r: f"CGST @ 9%: {r.randint(100, 9999)}.{r.randint(10, 99)}   SGST @ 9%: {r.randint(100, 9999)}.{r.randint(10, 99)}",
    lambda r: f"IGST @ 18%: Rs. {r.randint(1, 99)},{r.randint(100, 999)}.{r.randint(10, 99)}",
    lambda r: f"Invoice Date: {r.randint(1, 28):02d}-{r.randint(1, 12):02d}-2026   Due Date: {r.randint(1, 28):02d}/12/2026",
    lambda r: f"Supplier: {r.choice(COMPANIES)}",
    lambda r: f"Place of Supply: {r.choice(STATE)} ({r.choice(['27', '29', '33', '24'])})",
    lambda r: f"HSN 8479  Qty {r.randint(1, 50)}  Rate {r.randint(1, 900)}.{r.randint(10, 99)}",
    lambda r: f"PO No: PO-{r.randint(1000, 9999)}",
    lambda r: "Amount in words: Rupees One Lakh Eighteen Thousand Only",
    lambda r: "Subject to Pune jurisdiction. E. & O.E.",
    lambda r: f"Total Invoice Value (INR): {r.randint(1, 99)},{r.randint(10, 99)},{r.randint(100, 999)}.00",
]  # fmt: skip


def make_doc(rng: random.Random) -> Doc:
    doc = Doc("")
    parts: list[str] = []
    pos = 0
    items: list[Snip | Callable[[random.Random], str]] = [
        *rng.sample(SNIPPETS, rng.randint(5, 9)),
        *rng.sample(FILLER, rng.randint(2, 5)),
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


def generate(count: int = 300, seed: int = 21) -> list[Doc]:
    rng = random.Random(seed)  # noqa: S311  # synthetic test data, not secrets
    return [make_doc(rng) for _ in range(count)]
