"""Independent labelled holdout set of fictional Indian invoice-style documents.

All values are made up. Emails use ``.example`` domains, IFSC and SWIFT codes use
invented 4-letter bank prefixes, and company names are invented.
"""

from __future__ import annotations

import random
from collections.abc import Callable

from data_gen.masking.labelled import Doc, Label

Pair = tuple[str, str]
Gen = Callable[[random.Random], Pair]

_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

_MALE = [
    "Ramesh", "Suresh", "Anil", "Vikram", "Harpreet", "Gurmeet", "Venkatesh",
    "Srinivas", "Arun", "Manoj", "Biswajit", "Debashis", "Rajendra", "Mohammed",
    "Imran", "Faisal", "Joseph", "Thomas", "Kuldeep", "Sandeep", "Prakash",
    "Naresh", "Dilip", "Hemant", "Jignesh", "Ravindra", "Tushar", "Bhaskar",
]  # fmt: skip
_FEMALE = [
    "Sunita", "Lakshmi", "Priya", "Anjali", "Meenakshi", "Kavita", "Fatima",
    "Ayesha", "Rekha", "Pooja", "Shreya", "Gayatri", "Mamata", "Jyoti",
    "Harleen", "Deepa", "Nandini", "Swati", "Ananya", "Rashmi",
]  # fmt: skip
_SURNAMES = [
    "Sharma", "Iyer", "Reddy", "Naidu", "Patil", "Deshmukh", "Kulkarni",
    "Banerjee", "Chatterjee", "Das", "Gill", "Sandhu", "Singh", "Khan", "Ansari",
    "D'Souza", "Fernandes", "Nair", "Menon", "Pillai", "Joshi", "Patel", "Shah",
    "Mehta", "Yadav", "Gupta", "Agarwal", "Mishra", "Pandey", "Bora", "Hazarika",
    "Rao", "Hegde", "Shetty", "Kapoor", "Thakur", "Chaudhary", "Mukherjee",
    "Kurian", "Varghese",
]  # fmt: skip
_MIDDLE = ["Kumar", "Chandra", "Prasad", "Lal", "Devi", "Kumari", "Mohan", "Nath"]

_BANK_PREFIX = ["ZQBX", "MRVL", "TNKS", "WPLA", "GRHD", "QNTO", "VXLM", "JDRF"]
_HANDLES = ["okaxis", "ybl", "paytm", "upi", "ibl", "okbank", "axl", "fakebank"]
_COWORDS = [
    "Sarvodaya", "Pranav", "Nandanvan", "Kaveri", "Mahalaxmi", "Anantha",
    "Siddhivinayak", "Girnar", "Lotus Bloom", "Vrindavan", "Shreeji", "Aravali",
    "Brahmaputra", "Konark", "Malabar Spice", "Chenab", "Tirumala", "Ekta",
]  # fmt: skip
_COKIND = [
    "Traders", "Enterprises", "Textiles", "Industries", "Agro Products",
    "Hardware Mart", "Engineering Works", "Stationers", "Electricals", "Foods",
]  # fmt: skip
_COSUFFIX = ["Pvt Ltd", "LLP", "& Sons", "Co.", "Private Limited", "(India)"]
_PRODUCTS = [
    "Cotton bed sheets", "Steel almirah", "Jute bags (50 kg)", "LED panel 18W",
    "Basmati rice 25 kg", "A4 copier paper", "PVC conduit pipe", "Copper wire 2.5 sq mm",
    "Plastic crates", "Turmeric powder 1 kg", "Safety helmets", "Ceramic floor tiles",
]  # fmt: skip
_UNITS = ["Nos", "Kg", "Box", "Mtr", "Set", "Pkt"]
_STATES: list[tuple[str, str]] = [
    ("Maharashtra", "27"), ("Karnataka", "29"), ("Delhi", "07"),
    ("Tamil Nadu", "33"), ("Gujarat", "24"), ("Telangana", "36"),
    ("West Bengal", "19"), ("Uttar Pradesh", "09"), ("Rajasthan", "08"),
    ("Kerala", "32"),
]  # fmt: skip
# city, district, state, PIN prefix (3 digits), areas
_PLACES: list[tuple[str, str, str, str, list[str]]] = [
    ("Pune", "Pune", "Maharashtra", "411", ["Kothrud", "Baner", "Hadapsar", "Aundh"]),
    ("Nashik", "Nashik", "Maharashtra", "422", ["Panchavati", "College Road", "Satpur"]),
    ("Bengaluru", "Bengaluru Urban", "Karnataka", "560", ["Indiranagar", "Jayanagar", "Yelahanka"]),
    ("Mysuru", "Mysuru", "Karnataka", "570", ["Vijayanagar", "Kuvempunagar"]),
    ("Chennai", "Chennai", "Tamil Nadu", "600", ["T. Nagar", "Adyar", "Perambur"]),
    ("Coimbatore", "Coimbatore", "Tamil Nadu", "641", ["Gandhipuram", "Peelamedu"]),
    ("Ahmedabad", "Ahmedabad", "Gujarat", "380", ["Navrangpura", "Maninagar", "Vastrapur"]),
    ("Surat", "Surat", "Gujarat", "395", ["Adajan", "Varachha", "Piplod"]),
    ("Hyderabad", "Hyderabad", "Telangana", "500", ["Madhapur", "Ameerpet", "Kukatpally"]),
    ("Kolkata", "Kolkata", "West Bengal", "700", ["Salt Lake", "Behala", "Dum Dum"]),
    ("Lucknow", "Lucknow", "Uttar Pradesh", "226", ["Gomti Nagar", "Aliganj", "Indira Nagar"]),
    ("Jaipur", "Jaipur", "Rajasthan", "302", ["Malviya Nagar", "Vaishali Nagar", "Mansarovar"]),
    ("Kochi", "Ernakulam", "Kerala", "682", ["Edappally", "Kakkanad", "Palarivattom"]),
    ("New Delhi", "South Delhi", "Delhi", "110", ["Lajpat Nagar", "Saket", "Nehru Place"]),
    ("Ludhiana", "Ludhiana", "Punjab", "141", ["Model Town", "Sarabha Nagar"]),
    ("Bhubaneswar", "Khordha", "Odisha", "751", ["Saheed Nagar", "Patia"]),
    ("Guwahati", "Kamrup Metro", "Assam", "781", ["Beltola", "Ulubari", "Zoo Road"]),
    ("Indore", "Indore", "Madhya Pradesh", "452", ["Vijay Nagar", "Palasia"]),
    ("Patna", "Patna", "Bihar", "800", ["Boring Road", "Kankarbagh"]),
    ("Nagpur", "Nagpur", "Maharashtra", "440", ["Dharampeth", "Sadar"]),
]  # fmt: skip
_BUILDINGS = [
    "Sai Krupa Apartments", "Shanti Niketan CHS", "Om Residency", "Lakshmi Towers",
    "Ganga Jamuna Complex", "Rajdhani Plaza", "Green Meadows Society", "Krishna Heights",
    "Prestige Court", "Jai Hind Chambers", "Vasant Vihar Co-op Hsg Soc",
]  # fmt: skip
_LANDMARKS = [
    "Hanuman Mandir", "Bus Stand", "City Hospital", "Govt. School", "Railway Station",
    "Petrol Pump", "Market Yard", "Gurudwara", "Water Tank", "Old Post Office",
]  # fmt: skip
_VILLAGES = ["Rampur", "Kheda", "Sonpur", "Malkapur", "Dhamtari", "Nandgaon", "Hosur Kalan"]
_STD = ["022", "080", "044", "011", "040", "033", "020", "079"]
_ACCT_LABELS = [
    "A/c No: ", "Account No.: ", "Bank Account: ", "Current A/c ", "SB A/c No. ",
    "Khata sankhya: ", "A/C #", "Acct. Number - ", "Beneficiary A/c: ",
]  # fmt: skip
_IFSC_LABELS = ["IFSC: ", "IFSC Code: ", "IFS Code - ", "RTGS/NEFT IFSC: ", "Branch IFSC "]
_GSTIN_LABELS = ["GSTIN: ", "GST No.: ", "GSTIN/UIN: ", "GST Reg. No. ", "Supplier GSTIN - "]
_TITLES: list[tuple[str, str]] = [
    ("", "plain"), ("", "plain"), ("Shri ", "shri"), ("Smt. ", "smt"),
    ("Mr. ", "mr"), ("Dr. ", "dr"), ("Ms. ", "ms"),
]  # fmt: skip


class _B:
    """Text builder that records the exact span of each labelled value."""

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.pos = 0
        self.labels: list[Label] = []

    def t(self, s: str) -> _B:
        self.parts.append(s)
        self.pos += len(s)
        return self

    def v(self, kind: str, pair: Pair) -> _B:
        s, fmt = pair
        self.labels.append(Label(kind=kind, start=self.pos, end=self.pos + len(s), fmt=fmt))
        return self.t(s)

    def person(self, rng: random.Random, force_title: bool = False) -> _B:
        title, tag = rng.choice(_TITLES[2:] if force_title else _TITLES)
        s, fmt = gen_person(rng)
        self.t(title)
        return self.v("PERSON", (s, fmt if tag == "plain" else f"{fmt}_{tag}"))

    def doc(self) -> Doc:
        return Doc(text="".join(self.parts), labels=list(self.labels))


def _digits(rng: random.Random, n: int) -> str:
    return str(rng.randint(1, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(n - 1))


def _gstin_check(body: str) -> str:
    total = 0
    for i, ch in enumerate(body):
        prod = _ALNUM.index(ch) * (1 if i % 2 == 0 else 2)
        total += prod // 36 + prod % 36
    return _ALNUM[(36 - total % 36) % 36]


def gen_acct(rng: random.Random) -> Pair:
    d = _digits(rng, rng.randint(9, 18))
    style = rng.choice(["plain", "plain", "grouped4", "hyphen4", "grouped_short"])
    if style == "grouped4":
        return " ".join(d[i : i + 4] for i in range(0, len(d), 4)), "acct_grouped_space"
    if style == "hyphen4":
        return "-".join(d[i : i + 4] for i in range(0, len(d), 4)), "acct_grouped_hyphen"
    if style == "grouped_short":
        d = _digits(rng, rng.choice([11, 12]))
        return f"{d[:3]} {d[3:7]} {d[7:]}", "acct_grouped_irregular"
    return d, f"acct_plain_{len(d)}"


def gen_ifsc(rng: random.Random) -> Pair:
    tail = "".join(rng.choice(_ALNUM) for _ in range(6))
    return f"{rng.choice(_BANK_PREFIX)}0{tail}", "ifsc"


def gen_micr(rng: random.Random) -> Pair:
    return _digits(rng, 9), "micr"


def gen_swift(rng: random.Random) -> Pair:
    base = f"{rng.choice(_BANK_PREFIX)}IN{rng.choice(['BB', 'BM', 'DL', 'HY'])}"
    if rng.random() < 0.5:
        return base, "swift_8"
    return base + "".join(rng.choice(_ALNUM) for _ in range(3)), "swift_11"


def gen_upi(rng: random.Random) -> Pair:
    handle = rng.choice(_HANDLES)
    style = rng.choice(["name", "mobile", "name_digits"])
    if style == "mobile":
        return f"{rng.randint(6, 9)}{_digits(rng, 9)}@{handle}", "upi_mobile"
    first = rng.choice(_MALE + _FEMALE).lower()
    if style == "name_digits":
        return f"{first}{rng.randint(10, 99)}@{handle}", "upi_name_digits"
    return f"{first}.{rng.choice(_SURNAMES).lower().replace(chr(39), '')}@{handle}", "upi_name"


def gen_pan(rng: random.Random) -> Pair:
    typ = rng.choice("PCHFATBLJG")
    body = "".join(rng.choice(_UPPER) for _ in range(3)) + typ + rng.choice(_UPPER)
    return f"{body}{_digits(rng, 4)}{rng.choice(_UPPER)}", f"pan_type_{typ}"


def gen_gstin(rng: random.Random) -> Pair:
    pan, _ = gen_pan(rng)
    body = rng.choice(_STATES)[1] + pan + str(rng.randint(1, 9)) + "Z"
    return body + _gstin_check(body), "gstin_valid"


def gen_tan(rng: random.Random) -> Pair:
    letters = "".join(rng.choice(_UPPER) for _ in range(4))
    return f"{letters}{_digits(rng, 5)}{rng.choice(_UPPER)}", "tan"


def gen_cin(rng: random.Random) -> Pair:
    lead = rng.choice("LU")
    mid = "".join(rng.choice(_UPPER) for _ in range(2))
    year = rng.randint(1985, 2022)
    kind = rng.choice(["PLC", "PTC"])
    return f"{lead}{_digits(rng, 5)}{mid}{year}{kind}{_digits(rng, 6)}", "cin"


def gen_udyam(rng: random.Random) -> Pair:
    code = rng.choice(["MH", "KA", "TN", "GJ", "DL", "WB"])
    return f"UDYAM-{code}-{rng.randint(10, 33):02d}-{rng.randint(1000000, 9999999)}", "udyam"


def gen_email(rng: random.Random) -> Pair:
    dom = rng.choice(["pranavtraders", "kaveriagro", "mail.shreeji", "vendor.konark", "ekta-foods"])
    tld = rng.choice([".example", ".co.example", ".in.example"])
    style = rng.choice(["role", "dotted", "digits"])
    if style == "role":
        local = rng.choice(["accounts", "billing", "sales.desk", "info", "dispatch"])
        return f"{local}@{dom}{tld}", "email_role"
    first = rng.choice(_MALE + _FEMALE).lower()
    sur = rng.choice(_SURNAMES).lower().replace("'", "")
    if style == "dotted":
        return f"{first}.{sur}@{dom}{tld}", "email_person_dotted"
    return f"{first}_{sur[0]}{rng.randint(10, 99)}@{dom}{tld}", "email_person_digits"


def gen_phone(rng: random.Random) -> Pair:
    m = f"{rng.randint(6, 9)}{_digits(rng, 9)}"
    std = rng.choice(_STD)
    land = f"{rng.randint(2, 4)}{_digits(rng, 7)}"
    style = rng.choice(
        ["p91s", "zero", "hy55", "p91h", "p91n", "paren", "stdh", "stds", "toll", "tollh"]
    )
    if style == "p91s":
        return f"+91 {m[:5]} {m[5:]}", "phone_mobile_plus91_space"
    if style == "zero":
        return f"0{m}", "phone_mobile_zero_prefix"
    if style == "hy55":
        return f"{m[:5]}-{m[5:]}", "phone_mobile_hyphen_5_5"
    if style == "p91h":
        return f"+91-{m}", "phone_mobile_plus91_hyphen"
    if style == "p91n":
        return f"+91{m}", "phone_mobile_plus91_compact"
    if style == "paren":
        return f"({std}) {land[:4]} {land[4:]}", "phone_std_parens"
    if style == "stdh":
        return f"{std}-{land}", "phone_std_hyphen"
    if style == "stds":
        return f"{std} {land[:4]} {land[4:]}", "phone_std_space"
    if style == "toll":
        return f"1800 {rng.randint(100, 999)} {rng.randint(1000, 9999)}", "phone_tollfree_space"
    return f"1800-{rng.randint(100, 999)}-{rng.randint(1000, 9999)}", "phone_tollfree_hyphen"


def _pin(rng: random.Random, prefix: str) -> str:
    return prefix + f"{rng.randint(0, 999):03d}"


def gen_address(rng: random.Random) -> Pair:
    city, dist, state, pfx, areas = rng.choice(_PLACES)
    area = rng.choice(areas)
    pin = _pin(rng, pfx)
    spaced = f"{pin[:3]} {pin[3:]}"
    style = rng.choice(
        [
            "single",
            "landmark",
            "pinlabel",
            "spaced",
            "shop",
            "industrial",
            "village",
            "house",
            "wing",
        ]
    )
    if style == "single":
        s = f"Flat {rng.randint(101, 909)}, {rng.choice(_BUILDINGS)}, {area}, {city}, {state} {pin}"
        return s, "addr_singleline_flat"
    if style == "landmark":
        s = (
            f"Plot No. {rng.randint(1, 80)}, {area}\n"
            f"Near {rng.choice(_LANDMARKS)}, Opp. {rng.choice(_LANDMARKS)}\n"
            f"{city}, {state} - {spaced}"
        )
        return s, "addr_multiline_landmark"
    if style == "pinlabel":
        s = f"{rng.randint(1, 250)}/{rng.randint(1, 9)}, {area}, {city}, {dist}, {state}, PIN: {pin}"
        return s, "addr_pin_label"
    if style == "spaced":
        s = f"{rng.randint(1, 99)}, {rng.choice(_BUILDINGS)}, {area}, {city} - {spaced}"
        return s, "addr_pin_spaced"
    if style == "shop":
        s = (
            f"Shop No. {rng.randint(1, 40)}, Ground Floor, {rng.choice(_BUILDINGS)},\n"
            f"Behind {rng.choice(_LANDMARKS)}, {area},\n{city} {pin}, {state}"
        )
        return s, "addr_multiline_shop_behind"
    if style == "industrial":
        s = (
            f"Plot No. D-{rng.randint(1, 60)}, Phase {rng.choice(['I', 'II', 'III'])}, "
            f"Industrial Area, {area}, Dist. {dist}, {state} - {pin}"
        )
        return s, "addr_industrial_district"
    if style == "village":
        s = f"At & Post {rng.choice(_VILLAGES)}, Tal. {area}, Dist. {dist}, {state}, {pin}"
        return s, "addr_village_post_taluka"
    if style == "house":
        s = (
            f"H.No. {rng.randint(1, 9)}-{rng.randint(1, 99)}-{rng.randint(100, 999)}/{rng.randint(1, 9)}, "
            f"Road No. {rng.randint(1, 14)}, {area}, {city}, {state} {pin}"
        )
        return s, "addr_house_road"
    s = (
        f"{rng.choice(_BUILDINGS)}, {rng.choice('ABCD')} Wing, Flat {rng.randint(1, 12)}0{rng.randint(1, 9)},\n"
        f"{area}, {city}, {state}\nPIN Code {pin}"
    )
    return s, "addr_multiline_wing_pincode"


def gen_person(rng: random.Random) -> Pair:
    first = rng.choice(_MALE + _FEMALE)
    sur = rng.choice(_SURNAMES)
    style = rng.choice(
        [
            "two",
            "three",
            "init1",
            "init1b",
            "init2",
            "init2n",
            "single",
            "caps",
            "lastfirst",
            "capsinit",
        ]
    )
    if style == "two":
        return f"{first} {sur}", "person_two_part"
    if style == "three":
        return f"{first} {rng.choice(_MIDDLE + _MALE)} {sur}", "person_three_part"
    if style == "init1":
        return f"{rng.choice(_UPPER)}. {first}", "person_initial_first"
    if style == "init1b":
        return f"{first} {rng.choice(_UPPER)}.", "person_initial_last"
    if style == "init2":
        return f"{rng.choice(_UPPER)}. {rng.choice(_UPPER)}. {sur}", "person_initials_two"
    if style == "init2n":
        return f"{rng.choice(_UPPER)}.{rng.choice(_UPPER)}. {sur}", "person_initials_compact"
    if style == "single":
        return first, "person_single_name"
    if style == "caps":
        return f"{first} {rng.choice(_MIDDLE)} {sur}".upper(), "person_allcaps"
    if style == "lastfirst":
        return f"{sur}, {first}", "person_surname_first"
    return f"{rng.choice(_UPPER)} {rng.choice(_UPPER)} {sur.upper()}", "person_allcaps_initials"


def _company(rng: random.Random) -> str:
    return f"{rng.choice(_COWORDS)} {rng.choice(_COKIND)} {rng.choice(_COSUFFIX)}"


def _inr(n: int) -> str:
    s = str(n)
    if len(s) <= 3:
        return s
    head, tail = s[:-3], s[-3:]
    groups: list[str] = []
    while len(head) > 2:
        groups.insert(0, head[-2:])
        head = head[:-2]
    if head:
        groups.insert(0, head)
    return ",".join([*groups, tail])


def _date(rng: random.Random) -> str:
    sep = rng.choice(["-", "/"])
    return f"{rng.randint(1, 28):02d}{sep}{rng.randint(1, 12):02d}{sep}{rng.randint(2023, 2026)}"


def _invno(rng: random.Random) -> str:
    return rng.choice(
        [
            f"INV/24-25/{rng.randint(1, 999):04d}",
            f"GST-{rng.randint(1000, 9999)}",
            f"{rng.choice(['SB', 'TX', 'PB'])}/{rng.randint(100, 9999)}",
        ]
    )


def _items(rng: random.Random) -> tuple[str, int]:
    rows: list[str] = []
    total = 0
    for i in range(rng.randint(1, 3)):
        qty = rng.randint(2, 200)
        rate = rng.randint(40, 4500)
        amt = qty * rate
        total += amt
        rows.append(
            f"{i + 1}. {rng.choice(_PRODUCTS)} | HSN {rng.randint(1000, 9999)}{rng.choice(['', '00'])}"
            f" | {qty} {rng.choice(_UNITS)} | Rs. {_inr(rate)}.00 | {_inr(amt)}.00"
        )
    return "\n".join(rows) + "\n", total


def _taxes(rng: random.Random, total: int) -> str:
    half = total * 9 // 100
    if rng.random() < 0.5:
        return (
            f"CGST @9%: {_inr(half)}.00\nSGST @9%: {_inr(half)}.00\n"
            f"Grand Total: INR {_inr(total + 2 * half)}.00\n"
        )
    return f"IGST @18%: {_inr(2 * half)}.00\nGrand Total: Rs. {_inr(total + 2 * half)}.00\n"


def _acct_line(b: _B, rng: random.Random) -> None:
    b.t(rng.choice(_ACCT_LABELS)).v("BANK_ACCT", gen_acct(rng))


def _ifsc_line(b: _B, rng: random.Random) -> None:
    b.t(rng.choice(_IFSC_LABELS)).v("BANK_CODE", gen_ifsc(rng))


def _t_gst_invoice(rng: random.Random) -> Doc:
    b = _B()
    sup, buy = _company(rng), _company(rng)
    state, code = rng.choice(_STATES)
    b.t(f"TAX INVOICE\n{sup}\n").t(rng.choice(_GSTIN_LABELS)).v("TAX_ID", gen_gstin(rng))
    b.t("   PAN: ").v("TAX_ID", gen_pan(rng)).t("\nRegd. Office: ")
    b.v("ADDRESS", gen_address(rng)).t("\nPh: ").v("PHONE", gen_phone(rng))
    b.t(" | E-mail: ").v("EMAIL", gen_email(rng))
    b.t(f"\nInvoice No: {_invno(rng)}   Date: {_date(rng)}\nBill To: {buy}\n")
    b.v("ADDRESS", gen_address(rng)).t("\nGSTIN: ").v("TAX_ID", gen_gstin(rng))
    b.t(f"\nPlace of Supply: {state} ({code})\nSl | Description | HSN | Qty | Rate | Amount\n")
    rows, total = _items(rng)
    b.t(rows).t(_taxes(rng, total)).t("Bank Details:\n")
    _acct_line(b, rng)
    b.t("\n")
    _ifsc_line(b, rng)
    b.t(f"\nFor {sup}\n").person(rng).t("\nAuthorised Signatory\n")
    return b.doc()


def _t_vendor_bill(rng: random.Random) -> Doc:
    b = _B()
    sup = _company(rng)
    b.t(f"BILL OF SUPPLY / VENDOR BILL\nVendor: {sup}\nNaam: ").person(rng)
    b.t("\nPata: ").v("ADDRESS", gen_address(rng)).t("\nSampark: ").v("PHONE", gen_phone(rng))
    b.t(f"\nBill No. {_invno(rng)} dated {_date(rng)}\n")
    rows, total = _items(rng)
    b.t(rows).t(f"Amount payable: Rs. {_inr(total)}.00 (SAC {rng.randint(9950, 9999)})\n")
    if rng.random() < 0.6:
        b.t("Udyam Reg. No. ").v("TAX_ID", gen_udyam(rng)).t("\n")
    b.t("Payment via UPI: ").v("UPI", gen_upi(rng)).t("\n")
    b.t("Prepared by ").person(rng).t("\n")
    return b.doc()


def _t_payment_advice(rng: random.Random) -> Doc:
    b = _B()
    buy = _company(rng)
    b.t(f"PAYMENT ADVICE\nFrom: {buy}\nTo: ").person(rng, force_title=True).t("\n\n")
    b.t(
        f"We have remitted Rs. {_inr(rng.randint(10000, 9999999))}.00 against invoice {_invno(rng)} "
    )
    b.t(f"dated {_date(rng)} to account number ").v("BANK_ACCT", gen_acct(rng))
    b.t(" (IFSC ").v("BANK_CODE", gen_ifsc(rng)).t(").\n")
    if rng.random() < 0.5:
        b.t("MICR: ").v("BANK_CODE", gen_micr(rng)).t("  SWIFT: ").v("BANK_CODE", gen_swift(rng))
        b.t("\n")
    b.t("TDS deducted under TAN ").v("TAX_ID", gen_tan(rng))
    b.t(f" at 1% u/s 194C. UTR {rng.choice(_UPPER)}{_digits(rng, 15)}.\n")
    b.t("Queries: call ").v("PHONE", gen_phone(rng)).t(" or write to ").v("EMAIL", gen_email(rng))
    b.t(".\nRegards,\n").person(rng).t("\n")
    return b.doc()


def _t_purchase_order(rng: random.Random) -> Doc:
    b = _B()
    buy, sup = _company(rng), _company(rng)
    state, code = rng.choice(_STATES)
    b.t(f"PURCHASE ORDER No. PO/{rng.randint(1, 9999):05d}  Date {_date(rng)}\n")
    b.t(f"Buyer: {buy}\nCIN: ").v("TAX_ID", gen_cin(rng)).t("  PAN ").v("TAX_ID", gen_pan(rng))
    b.t(f"\nSupplier: {sup}\nSupplier address: ").v("ADDRESS", gen_address(rng))
    b.t(f"\nPlace of Supply: {state} (State Code {code})\n")
    b.t("Ship To: ").v("ADDRESS", gen_address(rng)).t("\nSite contact: ").person(rng)
    b.t(" (").v("PHONE", gen_phone(rng)).t(")\n")
    rows, total = _items(rng)
    b.t(rows).t(f"Order value: INR {_inr(total)}.00 plus GST as applicable\n")
    b.t("Supplier GSTIN ").v("TAX_ID", gen_gstin(rng)).t("\nApproved by ").person(rng)
    b.t(", Purchase Manager\n")
    return b.doc()


def _t_challan(rng: random.Random) -> Doc:
    b = _B()
    sup = _company(rng)
    b.t(f"DELIVERY CHALLAN\n{sup}\nChallan No. DC-{rng.randint(1, 9999)}  Date: {_date(rng)}\n")
    b.t("Consignee: ").person(rng).t("\nDeliver at: ").v("ADDRESS", gen_address(rng))
    b.t("\nContact no: ").v("PHONE", gen_phone(rng)).t("\n")
    rows, _ = _items(rng)
    b.t(rows)
    b.t("Vehicle No. ").t(f"MH{rng.randint(10, 49)}{rng.choice(_UPPER)}{rng.choice(_UPPER)}")
    b.t(f"{rng.randint(1000, 9999)}  Driver: ").person(rng).t(" ").v("PHONE", gen_phone(rng))
    b.t("\nReceived the goods in good condition.\nReceiver's signature: ___________  ")
    b.person(rng).t("\n")
    return b.doc()


def _t_email(rng: random.Random) -> Doc:
    b = _B()
    sup = _company(rng)
    b.t("From: ").v("EMAIL", gen_email(rng)).t("\nTo: ").v("EMAIL", gen_email(rng))
    b.t(f"\nSubject: Invoice {_invno(rng)} - payment details\n\nDear ")
    b.person(rng).t(",\n\n")
    b.t(f"Please find attached our invoice for Rs. {_inr(rng.randint(5000, 4999999))}.00. ")
    b.t("Kindly transfer the amount to ").t(rng.choice(_ACCT_LABELS)).v("BANK_ACCT", gen_acct(rng))
    b.t(", ").t(rng.choice(["IFSC ", "IFSC code: ", ""])).v("BANK_CODE", gen_ifsc(rng))
    b.t(". You may also pay on ").v("UPI", gen_upi(rng)).t(".\n")
    b.t("Our GST number is ").v("TAX_ID", gen_gstin(rng)).t(" and our office is at ")
    b.v("ADDRESS", gen_address(rng)).t(".\n\nThanks and regards\n").person(rng)
    b.t(f"\n{sup}\nMob: ").v("PHONE", gen_phone(rng)).t("\n")
    return b.doc()


def _t_bank_table(rng: random.Random) -> Doc:
    b = _B()
    sup = _company(rng)
    b.t(f"Vendor master extract - {sup}\n")
    b.t("| Field | Value |\n|---|---|\n| Account holder | ").person(rng)
    b.t(" |\n| Bank A/c | ").v("BANK_ACCT", gen_acct(rng))
    b.t(" |\n| IFSC | ").v("BANK_CODE", gen_ifsc(rng))
    if rng.random() < 0.5:
        b.t(" |\n| MICR | ").v("BANK_CODE", gen_micr(rng))
    b.t(" |\n| UPI VPA | ").v("UPI", gen_upi(rng))
    b.t(" |\n| GSTIN | ").v("TAX_ID", gen_gstin(rng))
    addr, addr_fmt = gen_address(rng)
    b.t(" |\n| Registered address | ").v("ADDRESS", (addr.replace("\n", ", "), addr_fmt + "_table"))
    b.t(" |\n| Mobile | ").v("PHONE", gen_phone(rng)).t(" |\n")
    return b.doc()


def _t_hindi_bill(rng: random.Random) -> Doc:
    b = _B()
    sup = _company(rng)
    b.t(f"BILL / CASH MEMO\n{sup}\nBill sankhya: {_invno(rng)}   Tareekh: {_date(rng)}\n")
    b.t("Grahak ka naam: ").person(rng).t("\nPata: ").v("ADDRESS", gen_address(rng))
    b.t("\nDooraabhash: ").v("PHONE", gen_phone(rng)).t("\n")
    rows, total = _items(rng)
    b.t(rows).t(f"Kul rakam: Rs. {_inr(total)}.00\n")
    b.t("Dukaan ka PAN ").v("TAX_ID", gen_pan(rng)).t("\nKhata sankhya ")
    b.v("BANK_ACCT", gen_acct(rng)).t(" IFSC ").v("BANK_CODE", gen_ifsc(rng))
    b.t("\nDhanyavaad. Maalik: ").person(rng).t("\n")
    return b.doc()


_TEMPLATES: list[Callable[[random.Random], Doc]] = [
    _t_gst_invoice,
    _t_vendor_bill,
    _t_payment_advice,
    _t_purchase_order,
    _t_challan,
    _t_email,
    _t_bank_table,
    _t_hindi_bill,
]


def generate(count: int = 200, seed: int = 31) -> list[Doc]:
    rng = random.Random(seed)  # noqa: S311
    return [_TEMPLATES[i % len(_TEMPLATES)](rng) for i in range(count)]
