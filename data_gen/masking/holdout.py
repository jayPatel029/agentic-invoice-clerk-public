"""Independent hold-out labelled set for PII-masking measurement.

All data is fictional. Emails use .example domains, UK phones use the Ofcom
drama ranges. Values are produced by generators; layouts place them in
invoice, remittance, purchase-order and e-mail style text and record exact
character offsets for every sensitive value.
"""

from __future__ import annotations

import random
import string
from collections.abc import Callable

from data_gen.masking.labelled import Doc, Label

# --------------------------------------------------------------------------
# document builder
# --------------------------------------------------------------------------


class _B:
    def __init__(self) -> None:
        self.parts: list[str] = []
        self.labels: list[Label] = []
        self.pos = 0

    def t(self, text: str) -> None:
        self.parts.append(text)
        self.pos += len(text)

    def v(self, kind: str, val: str, fmt: str) -> None:
        self.labels.append(Label(kind, self.pos, self.pos + len(val), fmt))
        self.t(val)

    def doc(self) -> Doc:
        return Doc("".join(self.parts), self.labels)


# --------------------------------------------------------------------------
# primitive helpers
# --------------------------------------------------------------------------


def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(n))


def _letters(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.ascii_uppercase) for _ in range(n))


def _alnum(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(n))


def _mod97(s: str) -> int:
    num = "".join(str(int(c, 36)) for c in s)
    return int(num) % 97


def iban_valid(iban: str) -> bool:
    s = iban.replace(" ", "").upper()
    return _mod97(s[4:] + s[:4]) == 1


_IBAN_BBAN: dict[str, tuple[int, Callable[[random.Random], str]]] = {
    "DE": (22, lambda r: _digits(r, 18)),
    "FR": (27, lambda r: _digits(r, 10) + _alnum(r, 11) + _digits(r, 2)),
    "ES": (24, lambda r: _digits(r, 20)),
    "IT": (27, lambda r: _letters(r, 1) + _digits(r, 10) + _alnum(r, 12)),
    "NL": (18, lambda r: _letters(r, 4) + _digits(r, 10)),
    "BE": (16, lambda r: _digits(r, 12)),
    "AT": (20, lambda r: _digits(r, 16)),
    "PT": (25, lambda r: _digits(r, 21)),
    "PL": (28, lambda r: _digits(r, 24)),
}


def _make_iban(rng: random.Random, cc: str) -> str:
    bban = _IBAN_BBAN[cc][1](rng)
    chk = 98 - _mod97(bban + cc + "00")
    return f"{cc}{chk:02d}{bban}"


def _iban(rng: random.Random, style: str | None = None, cc: str | None = None) -> tuple[str, str]:
    cc = cc or rng.choice(sorted(_IBAN_BBAN))
    style = style or rng.choice(["compact", "grouped"])
    raw = _make_iban(rng, cc)
    val = raw if style == "compact" else " ".join(raw[i : i + 4] for i in range(0, len(raw), 4))
    return val, f"iban_{cc.lower()}_{style}"


_GSTIN_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_check_char(body14: str) -> str:
    total = 0
    for i, ch in enumerate(body14):
        prod = _GSTIN_CHARS.index(ch) * (1 if i % 2 == 0 else 2)
        total += prod // 36 + prod % 36
    return _GSTIN_CHARS[(36 - total % 36) % 36]


def _pan(rng: random.Random) -> str:
    return (
        _letters(rng, 3)
        + rng.choice("CPHFATBLJG")
        + _letters(rng, 1)
        + _digits(rng, 4)
        + _letters(rng, 1)
    )


def _gstin(rng: random.Random) -> str:
    state = rng.choice(["27", "29", "07", "33", "24", "36", "19", "06"])
    body = state + _pan(rng) + rng.choice("123456789") + "Z"
    return body + gstin_check_char(body)


# --------------------------------------------------------------------------
# value generators per kind; each returns (value, style)
# --------------------------------------------------------------------------

_BANK_ACCT = {
    "in_digits": lambda r: _digits(r, r.randint(9, 18)),
    "in_spaced": lambda r: " ".join(_digits(r, 4) for _ in range(3)),
    "uk8": lambda r: _digits(r, 8),
    "us_digits": lambda r: _digits(r, r.randint(8, 12)),
    "de_kto": lambda r: _digits(r, r.randint(7, 10)),
}


def _bic(rng: random.Random, long: bool) -> str:
    cc = rng.choice(["DE", "FR", "ES", "IT", "NL", "BE", "AT", "PL", "GB", "IN"])
    base = _letters(rng, 4) + cc + _alnum(rng, 2)
    return base + (rng.choice(["XXX", _alnum(rng, 3)]) if long else "")


_BANK_CODE = {
    "ifsc": lambda r: _letters(r, 4) + "0" + _alnum(r, 6),
    "bic8": lambda r: _bic(r, False),
    "bic11": lambda r: _bic(r, True),
    "sortcode": lambda r: f"{_digits(r, 2)}-{_digits(r, 2)}-{_digits(r, 2)}",
    "sortcode_spaced": lambda r: f"{_digits(r, 2)} {_digits(r, 2)} {_digits(r, 2)}",
    "blz": lambda r: _digits(r, 8),
    "blz_grouped": lambda r: f"{_digits(r, 3)} {_digits(r, 3)} {_digits(r, 2)}",
    "aba": lambda r: rng_choice_aba(r),
}


def rng_choice_aba(r: random.Random) -> str:
    return r.choice(["01", "02", "03", "06", "11", "12", "21", "26", "31", "32"]) + _digits(r, 7)


def _vat_fr(r: random.Random) -> str:
    return "FR" + _digits(r, 2) + _digits(r, 9)


_TAX_ID = {
    "gstin": _gstin,
    "pan": _pan,
    "vat_de": lambda r: "DE" + _digits(r, 9),
    "vat_de_spaced": lambda r: "DE " + _digits(r, 9),
    "vat_fr": _vat_fr,
    "vat_fr_spaced": lambda r: "FR " + _digits(r, 2) + " " + _digits(r, 9),
    "vat_nl": lambda r: "NL" + _digits(r, 9) + "B" + _digits(r, 2),
    "vat_es": lambda r: "ES" + _letters(r, 1) + _digits(r, 7) + _letters(r, 1),
    "vat_it": lambda r: "IT" + _digits(r, 11),
    "vat_be": lambda r: "BE0" + _digits(r, 9),
    "vat_at": lambda r: "ATU" + _digits(r, 8),
    "vat_pl": lambda r: "PL" + _digits(r, 10),
    "vat_gb": lambda r: "GB" + _digits(r, 9),
    "vat_gb_spaced": lambda r: f"GB {_digits(r, 3)} {_digits(r, 4)} {_digits(r, 2)}",
    "ein": lambda r: f"{r.choice('123456789')}{_digits(r, 1)}-{_digits(r, 7)}",
}

_SLUGS = [
    "brightwell",
    "kestrel-parts",
    "olivar",
    "tarang-textiles",
    "northfield-tools",
    "zandvoort-log",
    "halcyon-office",
    "mistral-print",
]
_FIRSTS_ASCII = [
    "james",
    "emily",
    "oliver",
    "hannah",
    "lukas",
    "sofia",
    "mateo",
    "camille",
    "jonas",
    "priya",
    "rohan",
    "meera",
    "arjun",
    "tomasz",
    "elena",
]
_LASTS_ASCII = [
    "whitfield",
    "hartmann",
    "moreau",
    "navarro",
    "kowalski",
    "lindqvist",
    "bianchi",
    "okafor",
    "iyer",
    "deshmukh",
    "reddy",
    "kulkarni",
]


def _domain(r: random.Random) -> str:
    d = r.choice(_SLUGS) + ".example"
    return r.choice(["", "", "mail."]) + d


_EMAIL = {
    "dotted": lambda r: f"{r.choice(_FIRSTS_ASCII)}.{r.choice(_LASTS_ASCII)}@{_domain(r)}",
    "initial": lambda r: f"{r.choice(_FIRSTS_ASCII)[0]}{r.choice(_LASTS_ASCII)}@{_domain(r)}",
    "role": lambda r: (
        f"{r.choice(['accounts', 'billing', 'ap', 'finance', 'remittance', 'orders'])}@{_domain(r)}"
    ),
    "plus_tag": lambda r: f"{r.choice(['ap', 'invoices'])}+{_digits(r, 4)}@{_domain(r)}",
    "upper": lambda r: f"{r.choice(['ACCOUNTS', 'BILLING'])}@{r.choice(_SLUGS).upper()}.EXAMPLE",
    "underscore_digits": lambda r: (
        f"{r.choice(_FIRSTS_ASCII)}_{r.choice(_LASTS_ASCII)}{r.randint(1, 99)}@{_domain(r)}"
    ),
}


def _phone_tables() -> dict[str, Callable[[random.Random], str]]:
    return {
        "uk_london": lambda r: f"020 7946 {r.randint(0, 999):04d}",
        "uk_leeds": lambda r: f"0113 496 {r.randint(0, 999):04d}",
        "uk_mobile": lambda r: f"07700 900{r.randint(0, 999):03d}",
        "uk_intl": lambda r: f"+44 20 7946 {r.randint(0, 999):04d}",
        "uk_intl_mobile_compact": lambda r: f"+447700900{r.randint(0, 999):03d}",
        "us_parens": lambda r: f"({r.choice([212, 415, 312, 617])}) 555-01{_digits(r, 2)}",
        "us_dashes": lambda r: f"{r.choice([212, 415, 312, 617])}-555-01{_digits(r, 2)}",
        "us_dots": lambda r: f"{r.choice([212, 415, 312, 617])}.555.01{_digits(r, 2)}",
        "us_intl": lambda r: f"+1 {r.choice([212, 415, 312, 617])} 555 01{_digits(r, 2)}",
        "in_mobile_intl": lambda r: f"+91 {r.choice('6789')}{_digits(r, 4)} {_digits(r, 5)}",
        "in_mobile_plain": lambda r: f"{r.choice('6789')}{_digits(r, 9)}",
        "in_landline": lambda r: f"{r.choice(['022', '011', '080', '044'])}-{_digits(r, 8)}",
        "de_intl": lambda r: f"+49 {r.choice(['30', '89', '40'])} {_digits(r, 7)}",
        "de_national": lambda r: (
            f"0{r.choice(['30', '89', '40'])} / {_digits(r, 6)}-{_digits(r, 2)}"
        ),
        "fr_national": lambda r: (
            "0" + str(r.randint(1, 5)) + "".join(f" {_digits(r, 2)}" for _ in range(4))
        ),
        "fr_intl": lambda r: (
            f"+33 {r.randint(1, 5)} {_digits(r, 2)} {_digits(r, 2)} {_digits(r, 2)} {_digits(r, 2)}"
        ),
        "es_intl": lambda r: (
            f"+34 {r.choice(['91', '93', '96'])}{_digits(r, 1)} {_digits(r, 3)} {_digits(r, 3)}"
        ),
        "it_intl": lambda r: f"+39 0{r.choice(['2', '6'])} {_digits(r, 4)} {_digits(r, 4)}",
        "nl_intl": lambda r: f"+31 20 {_digits(r, 3)} {_digits(r, 4)}",
        "intl_00": lambda r: f"0049 {r.choice(['30', '89'])} {_digits(r, 8)}",
    }


_PHONE = _phone_tables()

_STREETS = [
    "Maple Avenue",
    "Oakridge Drive",
    "Cedar Street",
    "Harbor Road",
    "Elm Court",
    "Lakeview Boulevard",
]
_CITIES_US = [
    ("Springfield", "IL", "62704"),
    ("Dayton", "OH", "45401"),
    ("Madison", "WI", "53703"),
    ("Salem", "OR", "97301"),
]
_CITIES_IN = [
    ("Pune", "Maharashtra", "411019"),
    ("Bengaluru", "Karnataka", "560001"),
    ("Surat", "Gujarat", "395003"),
    ("Chennai", "Tamil Nadu", "600017"),
    ("Jaipur", "Rajasthan", "302001"),
]


def _addr_us(r: random.Random) -> str:
    c = r.choice(_CITIES_US)
    return f"{r.randint(10, 9999)} {r.choice(_STREETS)}, {c[0]}, {c[1]} {c[2]}"


def _addr_us_multiline(r: random.Random) -> str:
    c = r.choice(_CITIES_US)
    return f"{r.randint(10, 9999)} {r.choice(_STREETS)}\nSuite {r.randint(100, 950)}\n{c[0]}, {c[1]} {c[2]}"


def _addr_uk(r: random.Random) -> str:
    town = r.choice(["Bristol", "Leeds", "Norwich", "Exeter", "Derby"])
    return f"{r.randint(1, 140)} {r.choice(['Willow Lane', 'Station Road', 'Orchard Close', 'Mill Street'])}, {town} {_letters(r, 2)}{r.randint(1, 9)} {r.randint(1, 9)}{_letters(r, 2)}"


def _addr_de(r: random.Random) -> str:
    return f"{r.choice(['Hauptstraße', 'Bahnhofstraße', 'Gartenweg', 'Lindenallee'])} {r.randint(1, 120)}, {_digits(r, 5)} {r.choice(['Berlin', 'Hamburg', 'Köln', 'Leipzig'])}"


def _addr_fr(r: random.Random) -> str:
    return f"{r.randint(1, 90)} rue {r.choice(['des Lilas', 'Victor Hugo', 'du Marché', 'de la Gare'])}, {_digits(r, 5)} {r.choice(['Lyon', 'Paris', 'Nantes', 'Lille'])}"


def _addr_es(r: random.Random) -> str:
    return f"Calle {r.choice(['Mayor', 'del Olivo', 'Alcalá', 'de la Paz'])} {r.randint(1, 99)}, {_digits(r, 5)} {r.choice(['Madrid', 'Sevilla', 'Valencia'])}"


def _addr_pobox(r: random.Random) -> str:
    c = r.choice(_CITIES_US)
    return f"P.O. Box {r.randint(100, 9999)}, {c[0]}, {c[1]} {c[2]}"


def _addr_in_multi(r: random.Random) -> str:
    c = r.choice(_CITIES_IN)
    return f"Plot {r.randint(1, 80)}, Sector {r.randint(1, 20)}, {r.choice(['Industrial Area Phase II', 'MIDC Estate', 'Udyog Nagar'])}, {c[0]}, {c[1]} {c[2]}"


def _addr_in_flat(r: random.Random) -> str:
    c = r.choice(_CITIES_IN)
    return f"Flat {r.randint(101, 909)}, {r.choice(['Shanti Residency', 'Sai Heights', 'Lotus Apartments'])}, {r.choice(['MG Road', 'Station Road', 'Gandhi Marg'])}, {c[0]} {c[2]}"


def _addr_in_landmark(r: random.Random) -> str:
    c = r.choice(_CITIES_IN)
    return f"{r.randint(1, 300)}/{r.randint(1, 9)}, Near {r.choice(['Ganesh Temple', 'City Mall', 'Bus Stand'])}, {r.choice(['Nehru Nagar', 'Shivaji Colony', 'Ashok Vihar'])}, {c[0]}, {c[1]}"


_ADDRESS: dict[str, Callable[[random.Random], str]] = {
    "us_street": _addr_us,
    "us_multiline": _addr_us_multiline,
    "uk_street": _addr_uk,
    "de_street": _addr_de,
    "fr_street": _addr_fr,
    "es_street": _addr_es,
    "po_box": _addr_pobox,
    "in_multipart": _addr_in_multi,
    "in_flat": _addr_in_flat,
    "in_landmark": _addr_in_landmark,
}

# ---- persons ----

_FIRST_W = [
    "James",
    "Emily",
    "Oliver",
    "Hannah",
    "Lukas",
    "Sofia",
    "Mateo",
    "Camille",
    "Jonas",
    "Ingrid",
    "Tomasz",
    "Elena",
]
_LAST_W = [
    "Whitfield",
    "Hartmann",
    "Moreau",
    "Delacroix",
    "Navarro",
    "Kowalski",
    "Lindqvist",
    "Bianchi",
    "Okafor",
    "Fitzgerald",
]
_FIRST_IN = ["Priya", "Rohan", "Ananya", "Vikram", "Meera", "Arjun", "Sunita", "Karthik"]
_LAST_IN = ["Iyer", "Deshmukh", "Banerjee", "Reddy", "Kulkarni", "Chaudhary", "Venkataraman"]
_PARTICLE = [
    "Maria van der Berg",
    "Carlos de Souza",
    "Anna von Lindenau",
    "Fatima al-Hakim",
    "Pieter van Dijk",
    "Ahmed bin Rashid",
    "Lucia della Rovere",
    "Jan de Vries",
]
_HYPHEN = [
    "Charlotte Smythe-Baxter",
    "Anne-Sophie Lefèvre",
    "Jean-Luc Marchetti",
    "Marie-Claire Dubois",
    "Hans-Peter Vogel",
    "Ana-Maria Popescu",
]
_APOS = ["Siobhan O'Neill", "Declan O'Brien", "Maeve O'Sullivan", "Dara D'Arcy"]
_EAST = ["Zhang Wei", "Hiroshi Tanaka", "Park Min-jun", "Lin Mei", "Kim Soo-ah", "Nguyen Thi Lan"]
_SINGLE = ["Priya", "Kofi", "Dmitri", "Sven", "Aisha", "Rahul", "Ingrid"]
_TITLES = ["Dr.", "Mr.", "Ms.", "Mrs.", "Prof.", "Herr", "Frau", "Mme", "Sr.", "Shri", "Smt."]

PERSON_STYLES = [
    "full",
    "titled",
    "hyphen",
    "particle",
    "single",
    "indian",
    "east_asian",
    "middle_initial",
    "apostrophe",
    "all_caps",
]


def _person(rng: random.Random, style: str | None = None) -> tuple[str, str, str]:
    """Return (prefix, name, style). Prefix is plain text, not labelled."""
    style = style or rng.choice([s for s in PERSON_STYLES if s != "single"])
    prefix = ""
    if style == "full":
        name = f"{rng.choice(_FIRST_W)} {rng.choice(_LAST_W)}"
    elif style == "titled":
        prefix = rng.choice(_TITLES) + " "
        name = f"{rng.choice(_FIRST_W)} {rng.choice(_LAST_W)}"
    elif style == "hyphen":
        name = rng.choice(_HYPHEN)
    elif style == "particle":
        name = rng.choice(_PARTICLE)
    elif style == "single":
        name = rng.choice(_SINGLE)
    elif style == "indian":
        name = f"{rng.choice(_FIRST_IN)} {rng.choice(_LAST_IN)}"
        prefix = rng.choice(["", "", "Shri ", "Smt. ", "Mr. "])
    elif style == "east_asian":
        name = rng.choice(_EAST)
    elif style == "middle_initial":
        name = f"{rng.choice(_FIRST_W)} {rng.choice(string.ascii_uppercase)}. {rng.choice(_LAST_W)}"
    elif style == "apostrophe":
        name = rng.choice(_APOS)
    else:
        name = f"{rng.choice(_FIRST_W)} {rng.choice(_LAST_W)}".upper()
    return prefix, name, style


# --------------------------------------------------------------------------
# field writers
# --------------------------------------------------------------------------

_LABELS = {
    "IBAN": [
        "IBAN",
        "Beneficiary IBAN",
        "Account (IBAN)",
        "IBAN-Nr.",
        "Compte (IBAN)",
        "Cuenta IBAN",
        "Pay to IBAN",
    ],
    "BANK_ACCT": [
        "Account No.",
        "A/C",
        "Acct #",
        "Khata sankhya",
        "Kontonummer",
        "Numéro de compte",
        "Account number",
        "Bank a/c no",
        "Número de cuenta",
        "",
    ],
    "EMAIL": ["Email", "E-mail", "Courriel", "Correo", "Contact email", "Mail"],
    "PHONE": [
        "Tel",
        "Phone",
        "Telefon",
        "Téléphone",
        "Teléfono",
        "Mobile",
        "Ph.",
        "Contact no.",
        "Tel.",
    ],
    "ADDRESS": [
        "Address",
        "Adresse",
        "Dirección",
        "Ship to",
        "Registered office",
        "Billing address",
        "Delivery address",
    ],
    "PERSON": [
        "Contact",
        "Attn",
        "Ansprechpartner",
        "Authorised signatory",
        "Prepared by",
        "Approved by",
        "Contact person",
        "Responsable",
    ],
}
_CODE_LABELS = {
    "ifsc": ["IFSC", "IFSC Code", "IFS Code"],
    "bic8": ["BIC", "SWIFT", "SWIFT/BIC", "Swift code"],
    "bic11": ["BIC", "SWIFT", "SWIFT/BIC", "Swift code"],
    "sortcode": ["Sort code", "Sort Code", "S/C"],
    "sortcode_spaced": ["Sort code", "Sort Code"],
    "blz": ["BLZ", "Bankleitzahl"],
    "blz_grouped": ["BLZ", "Bankleitzahl"],
    "aba": ["ABA routing", "Routing number", "RTN", "ACH routing"],
}
_TAX_LABELS = {
    "gstin": ["GSTIN", "GST No.", "GST Reg. No.", "GSTIN/UIN"],
    "pan": ["PAN", "PAN No.", "Permanent Account Number"],
    "vat_de": ["USt-IdNr.", "VAT ID"],
    "vat_de_spaced": ["USt-IdNr.", "Umsatzsteuer-ID"],
    "vat_fr": ["N° TVA intracommunautaire", "TVA"],
    "vat_fr_spaced": ["N° TVA", "VAT No."],
    "vat_nl": ["BTW-nr.", "VAT"],
    "vat_es": ["NIF-IVA", "VAT No."],
    "vat_it": ["P.IVA", "Partita IVA"],
    "vat_be": ["BTW/TVA", "VAT"],
    "vat_at": ["UID-Nr.", "VAT ID"],
    "vat_pl": ["NIP (VAT)", "VAT No."],
    "vat_gb": ["VAT Reg No", "VAT number"],
    "vat_gb_spaced": ["VAT Reg No.", "VAT"],
    "ein": ["EIN", "Tax ID", "Federal Tax ID", "TIN"],
}
_TABLES: dict[str, dict[str, Callable[[random.Random], str]]] = {
    "BANK_ACCT": _BANK_ACCT,
    "BANK_CODE": _BANK_CODE,
    "TAX_ID": _TAX_ID,
    "EMAIL": _EMAIL,
    "PHONE": _PHONE,
    "ADDRESS": _ADDRESS,
}


def _value(rng: random.Random, kind: str, style: str | None = None) -> tuple[str, str]:
    """Return (value, fmt)."""
    if kind == "IBAN":
        return _iban(rng, None, style)
    table = _TABLES[kind]
    style = style or rng.choice(list(table))
    return table[style](rng), f"{kind.lower()}_{style}"


def _put(
    b: _B,
    rng: random.Random,
    kind: str,
    style: str | None = None,
    fmt_suffix: str = "",
    cc: str | None = None,
) -> str:
    val, fmt = _value(rng, kind, cc if kind == "IBAN" else style)
    b.v(kind, val, fmt + fmt_suffix)
    return fmt


def _person_put(b: _B, rng: random.Random, style: str | None = None, suffix: str = "") -> None:
    prefix, name, st = _person(rng, style)
    b.t(prefix)
    b.v("PERSON", name, f"person_{st}{suffix}")


def _label_for(rng: random.Random, kind: str, fmt: str) -> str:
    if kind == "BANK_CODE":
        return rng.choice(_CODE_LABELS[fmt.removeprefix("bank_code_")])
    if kind == "TAX_ID":
        return rng.choice(_TAX_LABELS[fmt.removeprefix("tax_id_")])
    return rng.choice(_LABELS[kind])


def _field(
    b: _B, rng: random.Random, kind: str, sep: str = ": ", style: str | None = None, end: str = "\n"
) -> None:
    """Write 'Label<sep>value<end>'; label depends on the value style."""
    if kind == "PERSON":
        b.t(rng.choice(_LABELS["PERSON"]) + sep)
        _person_put(b, rng)
        b.t(end)
        return
    val, fmt = _value(rng, kind, style)
    label = _label_for(rng, kind, fmt)
    if kind == "ADDRESS" and "\n" in val:
        sep = ":\n"
    if label:
        b.t(label + sep)
    b.v(kind, val, fmt)
    b.t(end)


# --------------------------------------------------------------------------
# non-sensitive filler
# --------------------------------------------------------------------------

_COMPANIES = [
    "Brightwell Supplies Ltd",
    "Kestrel Components GmbH",
    "Lumiere Papeterie SARL",
    "Olivar Distribuciones S.L.",
    "Tarang Textiles Pvt Ltd",
    "Northfield Tooling Inc.",
    "Zandvoort Logistics B.V.",
    "Halcyon Office Goods",
    "Mistral Print & Pack",
]
_PRODUCTS = [
    "A4 copy paper (box of 5 reams)",
    "Toner cartridge TC-410",
    "Ergonomic chair EC-22",
    "Cable ties 200mm (pack of 100)",
    "Steel shelving unit SH-8",
    "Whiteboard markers, assorted",
    "Cotton fabric roll 40m",
    "Pallet wrap 500mm",
    "LED desk lamp DL-3",
    "Packing tape 48mm",
]


def _inv_no(rng: random.Random) -> str:
    return rng.choice(["INV-", "RE-", "FA-", "BILL/"]) + f"2026-{rng.randint(1, 9999):05d}"


def _date(rng: random.Random) -> str:
    d, m, y = rng.randint(1, 28), rng.randint(1, 12), rng.choice([2025, 2026])
    return rng.choice([f"{d:02d}/{m:02d}/{y}", f"{y}-{m:02d}-{d:02d}", f"{d:02d}.{m:02d}.{y}"])


def _amount(rng: random.Random) -> str:
    return f"{rng.randint(1000, 9999999) / 100:,.2f}"


def _lines(rng: random.Random, n: int | None = None) -> str:
    rows = []
    for i in range(n or rng.randint(2, 4)):
        q, p = rng.randint(1, 60), rng.randint(200, 9000) / 100
        rows.append(f"{i + 1}  {rng.choice(_PRODUCTS):<34} {q:>3} x {p:>8.2f}  = {q * p:>10.2f}")
    return "\n".join(rows) + "\n"


# --------------------------------------------------------------------------
# layouts
# --------------------------------------------------------------------------


def _l_invoice_en(rng: random.Random) -> Doc:
    b = _B()
    co = rng.choice(_COMPANIES)
    b.t(f"{co}\n")
    _field(b, rng, "ADDRESS", end="\n", style=rng.choice(["us_street", "uk_street", "po_box"]))
    _field(b, rng, "PHONE")
    _field(b, rng, "EMAIL")
    _field(b, rng, "TAX_ID", style=rng.choice(["vat_gb", "vat_gb_spaced", "ein", "vat_de"]))
    b.t(
        f"\nINVOICE {_inv_no(rng)}   Date {_date(rng)}   Due {_date(rng)}\n\nBill to:\n{rng.choice(_COMPANIES)}\n"
    )
    b.t("Attn: ")
    _person_put(b, rng, "titled")
    b.t("\n")
    _field(b, rng, "ADDRESS", style="us_multiline", end="\n")
    b.t("\n" + _lines(rng))
    b.t(f"Total due: EUR {_amount(rng)}\n\nPayment by bank transfer to ")
    _put(b, rng, "IBAN")
    b.t(" (BIC ")
    _put(b, rng, "BANK_CODE", rng.choice(["bic8", "bic11"]))
    b.t(")\nQuote the invoice number as payment reference.\n")
    return b.doc()


def _l_rechnung_de(rng: random.Random) -> Doc:
    b = _B()
    b.t(f"{rng.choice(_COMPANIES)} - Rechnung Nr. {_inv_no(rng)}\nRechnungsdatum: {_date(rng)}\n\n")
    _field(b, rng, "ADDRESS", style="de_street")
    b.t("Ansprechpartner: ")
    _person_put(b, rng, rng.choice(["titled", "full", "hyphen"]))
    b.t(" (")
    _put(b, rng, "PHONE", rng.choice(["de_intl", "de_national"]))
    b.t(", ")
    _put(b, rng, "EMAIL", "dotted")
    b.t(")\n")
    _field(b, rng, "TAX_ID", style=rng.choice(["vat_de", "vat_de_spaced"]))
    b.t("\n" + _lines(rng))
    b.t(
        f"Rechnungsbetrag: {_amount(rng)} EUR, zahlbar innerhalb von 14 Tagen.\n\nBankverbindung:\n"
    )
    _field(b, rng, "BANK_CODE", style=rng.choice(["blz", "blz_grouped"]))
    _field(b, rng, "BANK_ACCT", style="de_kto")
    b.t("oder per SEPA: ")
    _put(b, rng, "IBAN", cc="DE")
    b.t("\n")
    return b.doc()


def _l_facture_fr(rng: random.Random) -> Doc:
    b = _B()
    b.t(f"FACTURE {_inv_no(rng)} du {_date(rng)}\nFournisseur : {rng.choice(_COMPANIES)}\n")
    b.t("Adresse : ")
    _put(b, rng, "ADDRESS", "fr_street")
    b.t("\nTéléphone : ")
    _put(b, rng, "PHONE", rng.choice(["fr_national", "fr_intl"]))
    b.t("\nContact comptabilité : Mme ")
    _person_put(b, rng, "hyphen")
    b.t(" - ")
    _put(b, rng, "EMAIL", "role")
    b.t("\n")
    _field(b, rng, "TAX_ID", style=rng.choice(["vat_fr", "vat_fr_spaced"]), sep=" : ")
    b.t("\n" + _lines(rng))
    b.t(
        f"Montant TTC : {_amount(rng)} EUR\nMerci de régler par virement sur le compte suivant :\nIBAN "
    )
    _put(b, rng, "IBAN", cc="FR")
    b.t("\nBIC ")
    _put(b, rng, "BANK_CODE", "bic11")
    b.t("\n")
    return b.doc()


def _l_factura_es(rng: random.Random) -> Doc:
    b = _B()
    b.t(f"Factura {_inv_no(rng)} / Fecha {_date(rng)}\nEmisor: {rng.choice(_COMPANIES)}\n")
    _field(b, rng, "TAX_ID", style="vat_es")
    _field(b, rng, "ADDRESS", style="es_street")
    _field(b, rng, "PHONE", style="es_intl")
    b.t("Persona de contacto: Sr. ")
    _person_put(b, rng, "particle")
    b.t(", correo ")
    _put(b, rng, "EMAIL", rng.choice(["dotted", "initial"]))
    b.t("\n\n" + _lines(rng))
    b.t(f"Total a pagar {_amount(rng)} EUR.\nTransferencia a ")
    _put(b, rng, "IBAN", cc="ES")
    b.t(" indicando el número de factura.\n")
    _field(b, rng, "BANK_ACCT", style="us_digits")
    return b.doc()


def _l_gst_invoice_in(rng: random.Random) -> Doc:
    b = _B()
    b.t(f"TAX INVOICE\n{rng.choice(_COMPANIES)}\n")
    _field(b, rng, "ADDRESS", style=rng.choice(["in_multipart", "in_flat", "in_landmark"]))
    _field(b, rng, "TAX_ID", style="gstin")
    _field(b, rng, "TAX_ID", style="pan")
    b.t(f"Invoice No: {_inv_no(rng)}   Date: {_date(rng)}   HSN 4802\n")
    b.t("Mobile: ")
    _put(b, rng, "PHONE", rng.choice(["in_mobile_intl", "in_mobile_plain", "in_landline"]))
    b.t("   ")
    _field(b, rng, "EMAIL", end="\n", style=rng.choice(["dotted", "role"]))
    b.t(
        "\n"
        + _lines(rng)
        + f"CGST 9%  SGST 9%   Grand total INR {_amount(rng)}\n\nBank details for NEFT/RTGS\n"
    )
    _field(b, rng, "BANK_ACCT", style=rng.choice(["in_digits", "in_spaced"]))
    _field(b, rng, "BANK_CODE", style="ifsc")
    b.t("For ")
    b.t(rng.choice(_COMPANIES))
    b.t("\nAuthorised signatory: ")
    _person_put(b, rng, "indian")
    b.t("\n")
    return b.doc()


def _l_remit_uk(rng: random.Random) -> Doc:
    b = _B()
    b.t(
        f"REMITTANCE ADVICE  ref {rng.randint(100000, 999999)}\nPaid to: {rng.choice(_COMPANIES)}\nPayment date {_date(rng)}   Amount GBP {_amount(rng)}\n\n"
    )
    _field(b, rng, "BANK_CODE", style=rng.choice(["sortcode", "sortcode_spaced"]))
    _field(b, rng, "BANK_ACCT", style="uk8")
    _field(b, rng, "TAX_ID", style=rng.choice(["vat_gb", "vat_gb_spaced"]))
    _field(b, rng, "PHONE", style=rng.choice(["uk_london", "uk_leeds", "uk_mobile", "uk_intl"]))
    _field(b, rng, "ADDRESS", style="uk_street")
    b.t("\nQueries to ")
    _person_put(b, rng, "full", "_in_sentence")
    b.t(" at ")
    _put(b, rng, "EMAIL", "dotted")
    b.t(" and we will reply within two working days.\n")
    return b.doc()


def _l_ach_us(rng: random.Random) -> Doc:
    b = _B()
    b.t(f"ACH PAYMENT SETUP FORM\nVendor: {rng.choice(_COMPANIES)}\n")
    b.t("Federal Tax ID (EIN): ")
    _put(b, rng, "TAX_ID", "ein")
    b.t("\nRemit-to: ")
    _put(b, rng, "ADDRESS", rng.choice(["us_street", "po_box"]))
    b.t("\nAccounts payable: ")
    _person_put(b, rng, "middle_initial")
    b.t(" | ")
    _put(b, rng, "PHONE", rng.choice(["us_parens", "us_dashes", "us_dots", "us_intl"]))
    b.t(" | ")
    _put(b, rng, "EMAIL", "plus_tag")
    b.t("\n\nBank routing (ABA): ")
    _put(b, rng, "BANK_CODE", "aba")
    b.t("\nChecking account: ")
    _put(b, rng, "BANK_ACCT", "us_digits")
    b.t(f"\nEffective {_date(rng)}. Net 30. Last invoice {_inv_no(rng)} for USD {_amount(rng)}.\n")
    return b.doc()


def _l_advice_table(rng: random.Random) -> Doc:
    b = _B()
    b.t(f"PAYMENT RUN {rng.randint(1000, 9999)} - {_date(rng)}\n")
    b.t(f"{'Payee':<26}{'IBAN':<36}{'Amount':>12}\n")
    for _ in range(rng.randint(3, 4)):
        _person_put(
            b, rng, rng.choice(["full", "particle", "hyphen", "apostrophe", "east_asian"]), "_table"
        )
        pad = 26 - len(b.parts[-1])
        b.t(" " * max(pad, 1))
        val, fmt = _iban(rng, "grouped")
        b.v("IBAN", val, fmt + "_table")
        b.t(" " * max(36 - len(val), 1) + f"{_amount(rng):>12}\n")
    b.t(f"\nRun total: {_amount(rng)}  Items: {rng.randint(3, 40)}\nQuestions: ")
    _put(b, rng, "EMAIL", "role")
    b.t("\n")
    return b.doc()


def _l_email_bankchange(rng: random.Random) -> Doc:
    b = _B()
    b.t(f"Subject: Updated bank details - {rng.choice(_COMPANIES)}\n\nHi ")
    _person_put(b, rng, "single", "_greeting")
    b.t(",\n\nFrom next month please pay our invoices to the new account. The IBAN is ")
    _put(b, rng, "IBAN", fmt_suffix="_in_sentence")
    b.t(" and the BIC is ")
    _put(b, rng, "BANK_CODE", rng.choice(["bic8", "bic11"]))
    b.t(
        f". Invoice {_inv_no(rng)} for EUR {_amount(rng)} is already due, so it would be great to use the new details for that one too.\n\nIf anything looks odd, call me on "
    )
    _put(
        b,
        rng,
        "PHONE",
        rng.choice(["intl_00", "de_intl", "fr_intl", "nl_intl", "it_intl"]),
        "_in_sentence",
    )
    b.t(" or write to ")
    _put(b, rng, "EMAIL", "dotted")
    b.t(".\n\nKind regards,\n")
    _person_put(b, rng, "titled", "_signature")
    b.t("\nFinance Department\n")
    _put(b, rng, "ADDRESS", rng.choice(["de_street", "fr_street", "es_street"]), "_signature")
    b.t("\n")
    return b.doc()


def _l_purchase_order(rng: random.Random) -> Doc:
    b = _B()
    b.t(
        f"PURCHASE ORDER PO-{rng.randint(10000, 99999)}\nOrder date {_date(rng)}   Currency EUR   Terms 30 days\n\nSHIP TO\n"
    )
    b.t(rng.choice(_COMPANIES) + "\n")
    _put(b, rng, "ADDRESS", rng.choice(["us_multiline", "de_street", "uk_street"]))
    b.t("\nReceiving contact: ")
    _person_put(b, rng, "full")
    b.t(", tel ")
    _put(b, rng, "PHONE")
    b.t("\nBuyer: ")
    _person_put(b, rng, "all_caps", "_buyer")
    b.t("  <")
    _put(b, rng, "EMAIL", rng.choice(["dotted", "upper"]))
    b.t(">\n")
    _field(b, rng, "TAX_ID", style=rng.choice(["vat_nl", "vat_it", "vat_be", "vat_at", "vat_pl"]))
    b.t("\n" + _lines(rng, 3))
    b.t("Supplier payment details on file (do not email bank details): ")
    _put(b, rng, "IBAN", fmt_suffix="_po")
    b.t("\n")
    return b.doc()


def _l_kv_dump(rng: random.Random) -> Doc:
    b = _B()
    b.t(
        f"Vendor master data export\nRecord id {rng.randint(10000, 99999)}  Changed {_date(rng)}  Status ACTIVE\n---\n"
    )
    kinds = ["IBAN", "BANK_ACCT", "BANK_CODE", "TAX_ID", "EMAIL", "PHONE", "ADDRESS", "PERSON"]
    rng.shuffle(kinds)
    seps = rng.choice([": ", " = ", " - ", "\t"])
    for k in kinds[: rng.randint(6, 8)]:
        _field(b, rng, k, sep=seps)
        if rng.random() < 0.3:
            b.t(f"Credit limit: {_amount(rng)}\n")
    b.t("---\nEnd of record\n")
    return b.doc()


def _l_story(rng: random.Random) -> Doc:
    b = _B()
    b.t("Dear accounts team,\n\nOur contact for the Kestrel order is ")
    _person_put(b, rng, "indian", "_in_sentence")
    b.t(", who can be reached on ")
    _put(b, rng, "PHONE", rng.choice(["in_mobile_intl", "uk_mobile", "us_intl"]), "_in_sentence")
    b.t(". Please send the signed delivery note to ")
    _put(
        b,
        rng,
        "ADDRESS",
        rng.choice(["in_multipart", "in_flat", "us_street", "uk_street"]),
        "_in_sentence",
    )
    b.t(f", and copy {_inv_no(rng)} to ")
    _put(b, rng, "EMAIL", "underscore_digits")
    b.t(".\n\nThe refund of EUR ")
    b.t(_amount(rng))
    b.t(" should go back to ")
    _person_put(b, rng, "middle_initial", "_in_sentence")
    b.t("'s account ")
    _put(b, rng, "IBAN", fmt_suffix="_in_sentence")
    b.t(". Our company registration shows ")
    _put(
        b,
        rng,
        "TAX_ID",
        rng.choice(["vat_de", "vat_fr", "vat_es", "vat_it", "vat_gb"]),
        "_in_sentence",
    )
    b.t(" for VAT purposes.\n\nThank you,\n")
    _person_put(b, rng, "single", "_signature")
    b.t("\n")
    return b.doc()


def _l_indian_payment(rng: random.Random) -> Doc:
    b = _B()
    b.t(f"Vendor payment confirmation\nVoucher {rng.randint(1000, 99999)}  Dt. {_date(rng)}\n")
    b.t("Party: ")
    b.t(rng.choice(_COMPANIES))
    b.t("\nKind attn: ")
    _person_put(b, rng, "indian")
    b.t("\nKhata sankhya ")
    _put(b, rng, "BANK_ACCT", rng.choice(["in_digits", "in_spaced"]))
    b.t("  IFSC ")
    _put(b, rng, "BANK_CODE", "ifsc")
    b.t("\nGST ")
    _put(b, rng, "TAX_ID", "gstin")
    b.t("  PAN ")
    _put(b, rng, "TAX_ID", "pan")
    b.t("\nPhone ")
    _put(b, rng, "PHONE", rng.choice(["in_mobile_intl", "in_mobile_plain"]))
    b.t(" / ")
    _put(b, rng, "EMAIL", "dotted")
    b.t(
        f"\nAmount released: INR {_amount(rng)} against {_inv_no(rng)} ({rng.randint(1, 99)} items)\n"
    )
    return b.doc()


_LAYOUTS = [
    _l_invoice_en,
    _l_rechnung_de,
    _l_facture_fr,
    _l_factura_es,
    _l_gst_invoice_in,
    _l_remit_uk,
    _l_ach_us,
    _l_advice_table,
    _l_email_bankchange,
    _l_purchase_order,
    _l_kv_dump,
    _l_story,
    _l_indian_payment,
]


def generate(count: int = 200, seed: int = 11) -> list[Doc]:
    rng = random.Random(seed)  # noqa: S311
    docs = []
    for i in range(count):
        docs.append(_LAYOUTS[i % len(_LAYOUTS)](rng))
    return docs
