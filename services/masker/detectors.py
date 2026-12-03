"""Rule-based detectors for sensitive values in invoice text (M5, security-critical).

Each detector returns spans (start, end, kind). Formats with a checksum are validated
(IBAN mod-97, GSTIN mod-36, German VAT ISO 7064 MOD 11,10), so a look-alike number is not
masked as one. Values without a fixed format (account numbers, person names, addresses)
are found by the label in front of them ("A/c No:", "Attn:", "Address:") or by shape
(a street name with a number, a standalone 11-18 digit number).

Over-masking is preferred to under-masking: a false positive costs the model one readable
value; a miss sends a sensitive value to a third party. Recall is measured per kind on a
labelled synthetic set (`make mask-eval`); misses are reported, not hidden.

Not covered (by design, see the threat model): company names, dates, amounts and line
items stay readable because the task needs them. Names without a label in front of them
are not found.
"""

import re
from dataclasses import dataclass

KINDS = (
    "IBAN",
    "EMAIL",
    "UPI",
    "TAX_ID",
    "BANK_CODE",
    "BANK_ACCT",
    "PHONE",
    "ADDRESS",
    "PERSON",
    "NUMBER",
)
_PRIORITY = {k: i for i, k in enumerate(KINDS)}  # used to break ties between equal spans


@dataclass(frozen=True, order=True)
class Span:
    start: int
    end: int
    kind: str
    labelled: bool = False  # found by the label in front of it (wins ties over shape-only)


# ------------------------------------------------------------------ checksums


# IBAN length per country (ISO 13616 registry). Unlisted countries are not accepted.
IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28,
    "IE": 22, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31,
    "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24, "SA": 24, "SE": 24, "SI": 19, "SK": 24,
    "SM": 27, "TR": 26,
}  # fmt: skip


def iban_valid(raw: str) -> bool:
    s = re.sub(r"\s", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s) or IBAN_LENGTHS.get(s[:2]) != len(s):
        return False
    n = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(n) % 97 == 1


_B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_valid(raw: str) -> bool:
    s = raw.upper()
    if not re.fullmatch(r"\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]", s):
        return False
    total = 0
    for i, c in enumerate(s[:14]):
        p = _B36.index(c) * (2 if i % 2 else 1)
        total += p // 36 + p % 36
    return _B36[(36 - total % 36) % 36] == s[14]


def ustid_valid(raw: str) -> bool:
    """German VAT ID (USt-IdNr.): DE + 9 digits, ISO 7064 MOD 11,10 check digit."""
    s = re.sub(r"\s", "", raw).upper()
    if not re.fullmatch(r"DE\d{9}", s):
        return False
    product = 10
    for d in s[2:10]:
        total = (int(d) + product) % 10 or 10
        product = (2 * total) % 11
    check = 11 - product
    return (0 if check == 10 else check) == int(s[10])


# ------------------------------------------------------------------ patterns

_I = re.IGNORECASE
# Labels may be followed by punctuation and a second (translated) label: "Konto / Account".
_SEP = r"[ \t]*(?:[.:#/\-][ \t]*)*"
_END = r"(?=$|[\n|;]|[ \t]{2,})"  # end of a field: line end, pipe, semicolon or a wide gap

_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ ]?[A-Za-z0-9]){11,30}")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_GSTIN = re.compile(r"(?<![A-Z0-9])\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Z0-9])")
_PAN = re.compile(r"(?<![A-Z0-9])[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z](?![A-Z0-9])")
_USTID = re.compile(r"(?<![A-Z0-9])DE ?\d{9}(?![0-9])")
_TAX_LABELLED = re.compile(
    r"\b(?:VAT(?:[ \t]*(?:ID|No|Number|Reg(?:istration)?))?|Tax[ \t]*(?:ID|No|Number)|TIN|UID|"
    r"USt-?IdNr|GSTIN|PAN)\b"
    + _SEP
    # Country prefix, then 7-13 characters, single spaces allowed ("GB 587 2830 76").
    # Spans with fewer than 5 digits are dropped in detect() ("VAT number to follow").
    + r"(?P<v>[A-Z]{2}[ ]?[0-9A-Z](?:[ ]?[0-9A-Z]){6,12})(?![0-9A-Z])",
    _I,
)
_IFSC = re.compile(r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])")
_COUNTRIES = set(
    [
        "AT",
        "BE",
        "BG",
        "CH",
        "CY",
        "CZ",
        "DE",
        "DK",
        "EE",
        "ES",
        "FI",
        "FR",
        "GB",
        "GR",
        "HR",
        "HU",
        "IE",
        "IN",
        "IS",
        "IT",
        "LI",
        "LT",
        "LU",
        "LV",
        "MT",
        "NL",
        "NO",
        "PL",
        "PT",
        "RO",
        "SE",
        "SI",
        "SK",
        "US",
        "AE",
        "SG",
    ]
)
_BIC_SHAPE = r"[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?"
_BIC_LABELLED = re.compile(
    r"\b(?i:BIC|SWIFT(?:[ \t]*code)?|Bank[ \t]*code|Bank|BNK|IFSC(?:[ \t]*code)?)\b"
    + _SEP
    + r"(?P<v>"
    + _BIC_SHAPE
    + r"|[A-Z]{4}0[A-Z0-9]{6})(?![A-Z0-9])",  # the value is upper case: 'bank transfer' is not a BIC
)
_BLZ = re.compile(
    r"\b(?:BLZ|Bankleitzahl|Sort[ \t]*code)\b"
    + _SEP
    + r"(?P<v>\d{2,3}(?:[ \-]?\d{2,3}){1,3})(?!\d)",
    _I,
)
# Indian identifiers by label: TAN (tax deduction account), CIN (company), GST number.
_TAX_IN_LABELLED = re.compile(
    r"\b(?i:TAN|CIN|GSTIN(?:/UIN)?|GST(?:[ \t]*(?:No|Number|Reg(?:istration)?))?)\b"
    + _SEP
    + r"(?P<v>[0-9A-Z]{10,21})(?![0-9A-Z])"
)
_CIN = re.compile(r"(?<![A-Z0-9])[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}(?![A-Z0-9])")
# UPI payment address (VPA): name@handle with no domain dot ('a@b.example' is an email).
_UPI = re.compile(r"(?<![\w.+-])[A-Za-z0-9][\w.-]{1,255}@[A-Za-z][A-Za-z0-9]{1,63}(?![\w@-]|\.\w)")
_BIC11 = re.compile(r"(?<![A-Z0-9])[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}[A-Z0-9]{3}(?![A-Z0-9])")
_ACCT_LABELLED = re.compile(
    r"\b(?:A/?C(?:[ \t]*No)?|Acct|ACC|Account(?:[ \t]*(?:No|Number))?|Konto(?:nummer)?|Kto)\b"
    + _SEP
    + r"(?:Account(?:[ \t]*(?:No|Number))?"
    + _SEP
    + r")?"
    + r"(?P<v>\d(?:[ \-]?\d){8,17})(?!\d|[.,]\d)",
    _I,
)
# Any 9-18 digit run (single spaces allowed) that is not part of an amount. The outbound
# scan blocks such runs, so masking them avoids needless quarantines.
_LONG_DIGITS = re.compile(r"(?<![\d.,\-])\d{11,18}(?!\d|[.,]\d)")
_ANY_DIGITS = re.compile(r"(?<![\d.,\-])\d(?: ?\d){8,17}(?!\d|[.,]\d)")
_PHONE_INTL = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ \-]?\(?\d{1,5}\)?){2,5}(?![\d])")
_PHONE_LABELLED = re.compile(
    r"\b(?:Tel(?:ephone|efon)?|Phone|Ph|Mobile|Mob|Fax|Handy)\b"
    + _SEP
    + r"(?P<v>\+?\(?\d[\d \-()/]{6,18}\d)(?![\d])",
    _I,
)
_PHONE_DOTTED = re.compile(r"(?<![\d.])(?:\+\d{1,3}[. ]?)?0?\d{2,4}\.\d{3,4}\.\d{3,4}(?![\d.]|,\d)")
_IN_MOBILE = re.compile(r"(?<![\d.,\-])[6-9]\d{9}(?!\d|[.,]\d)")
# Words that start a field never belong to a name ("Attn: A B Attn: C D" is two names).
_STOP = (
    r"(?!(?i:Attn|Attention|Contact|Tel|Telephone|Telefon|Phone|Mobile|Fax|Email|E-mail|Mail|"
    r"Address|Anschrift|Adresse|Account|Konto|Bank|IBAN|BIC|SWIFT|IFSC|UPI|VAT|Tax|GSTIN|GST|"
    r"PAN|TAN|CIN|HSN|SAC|INR|Invoice|Total|Date|Due|Ref|Signed|Regards|Dear|Person|Authori[sz]ed|"
    r"Signatory|Mr|Mrs|Ms|Dr|Shri|Smt|Sh|Kumari|Prof|Herr|Frau)\b)"
)
_TITLE = r"(?:(?:Mr|Mrs|Ms|Dr|Shri|Smt|Sh|Kumari|Prof|Herr|Frau)\.?[ \t]+)?"  # not part of the name
# A name word: capitalised, may join parts with ' or - (O'Brien, Anne-Marie); or all capitals.
_WORD = _STOP + (
    r"(?:[A-ZÄÖÜ](?:[a-zäöüß]+|(?=['\-]))(?:['\-][A-ZÄÖÜa-zäöüß][a-zäöüß]+)*|[A-Z]{2,}(?![a-z]))"
)
_PARTICLE = r"(?:de|da|di|du|van|von|der|den|del|la|le|bin|al)"
# One to three name words; lower-case particles may sit between them (Lena van der Berg).
# One word is enough after a label ("Contact: Priya", "Dear Ms Iyer").
# A middle initial ("Aditya N. Sharma") may sit between name words.
_NAME = _WORD + r"(?:[ \t]+(?:" + _PARTICLE + r"[ \t]+)*(?:[A-Z]\.[ \t]+)?" + _WORD + r"){0,2}"
# Labels match in any case ("Contact Person"); the name itself must look like a name.
_PERSON_LABELLED = re.compile(
    r"\b(?i:Attn|Attention|Kind[ \t]+Attention|Contact(?:[ \t]+person)?|Ansprechpartner(?:in)?|"
    r"Prepared[ \t]+by|Issued[ \t]+by|Approved[ \t]+by|Checked[ \t]+by|Signed|"
    r"Authori[sz]ed[ \t]+Signatory|Proprietor|Partner|Director|Name|"
    r"Mr|Mrs|Ms|Dr|Shri|Smt|Kumari|Herr|Frau|Dear)\b" + _SEP + _TITLE + r"(?P<v>" + _NAME + r")",
)
# The name printed on the line above "Authorised Signatory" / "Proprietor".
_SIGNATORY_ABOVE = re.compile(
    r"(?m)^[ \t]*" + _TITLE + r"(?P<v>" + _NAME + r")[ \t]*\n[ \t]*\(?"
    r"(?i:Authori[sz]ed[ \t]+Signatory|Proprietor|Partner|Director)\b"
)
_REGARDS = re.compile(
    r"\b(?:Kind regards|Regards|Sincerely|Mit freundlichen Gr(?:ü|ue)ßen)\b,?[ \t]*\n?[ \t]*(?P<v>"
    + _NAME
    + r")"
)
_ADDRESS_LABELLED = re.compile(
    r"\b(?:Address|Addr|Anschrift|Adresse|Registered[ \t]+office|Regd\.?[ \t]*office|Ship[ \t]+to|"
    r"Deliver(?:y)?[ \t]+(?:to|address)|Postal[ \t]+address|Lieferadresse)\b"
    + _SEP
    + r"(?:Address"
    + _SEP
    + r")?(?P<v>[^\n|;]*?\S)"
    + _END,
    _I,
)
_STREET_EN = re.compile(
    r"\b\d{1,4}[A-Za-z]?,?[ \t]+(?:[A-Z][a-z]+[ \t]+){1,3}"
    r"(?:Street|St\.|Road|Rd\.?|Lane|Avenue|Ave\.?|Marg|Nagar|Way|Drive|Close|Square)\b[^\n|;]*?(?="
    + _END[3:]
)
_PO_BOX = re.compile(
    r"\b(?:P\.?[ ]?O\.?[ ]?Box|Post[ \t]+Box(?:[ \t]+No\.?)?|Postfach)[ \t]*\d{1,6}[^\n|;]*?(?="
    + _END[3:],
    _I,
)
_STREET_DE = re.compile(
    r"\b[A-ZÄÖÜ][a-zäöüß]+(?:straße|strasse|weg|allee|platz|gasse|ring)[ \t]+\d{1,4}[a-z]?\b"
    r"[^\n|;]*?(?=" + _END[3:]
)


# Indian postal address: a comma-separated line ending in "<City> 400093" (PIN code, first
# digit 1-9, optionally "City - 400 093", optionally ", India"). The span starts at the line
# start or after the last ':', '|' or ';' before the PIN.
_PIN_END = re.compile(
    r"[A-Z][a-z]+(?:[ ][A-Z][a-z]+)?(?:[ ]*[-,][ ]*|[ ]+)"
    r"(?P<pin>(?<![\d.,])[1-9]\d{2}[ ]?\d{3})(?!\d|[.,]\d)(?:,?[ ]?India)?"
)
_AMOUNT = re.compile(r"\d\.\d{2}\b")
_LEAD_IN = re.compile(r"[ \t]*[^,\d\n]*?\b(?:to|at)[ \t]+")


def _indian_addresses(text: str) -> list[Span]:
    out = []
    for m in _PIN_END.finditer(text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        start = max(line_start, *(text.rfind(c, line_start, m.start()) + 1 for c in ":|;"))
        lead = _LEAD_IN.match(text, start, m.start())  # "Remit to ", "Deliver at "
        if lead:
            start = lead.end()
        segment = text[start : m.end()]
        if "," in segment and not _AMOUNT.search(segment):
            out.append(Span(start, m.end(), "ADDRESS"))
    return out


def _groups(rx: re.Pattern[str], text: str, kind: str) -> list[Span]:
    return [Span(m.start("v"), m.end("v"), kind, labelled=True) for m in rx.finditer(text)]


def _whole(rx: re.Pattern[str], text: str, kind: str) -> list[Span]:
    return [Span(m.start(), m.end(), kind) for m in rx.finditer(text)]


def _ibans(text: str) -> list[Span]:
    out = []
    for m in _IBAN.finditer(text):
        s = m.group()
        # The pattern may run into the next word ("... 31 BIC"); keep the longest valid prefix.
        for end in range(len(s), 14, -1):
            cand = s[:end].rstrip()
            if len(cand) == end and iban_valid(cand):
                out.append(Span(m.start(), m.start() + end, "IBAN"))
                break
    return out


def _digits(s: str) -> int:
    return sum(c.isdigit() for c in s)


def detect(text: str) -> list[Span]:
    """All sensitive spans, overlaps resolved: longest first, then by kind priority."""
    found: list[Span] = []
    found += _ibans(text)
    found += _whole(_EMAIL, text, "EMAIL")
    found += [s for s in _whole(_GSTIN, text, "TAX_ID") if gstin_valid(text[s.start : s.end])]
    found += _whole(_PAN, text, "TAX_ID")
    found += [s for s in _whole(_USTID, text, "TAX_ID") if ustid_valid(text[s.start : s.end])]
    found += [
        s for s in _groups(_TAX_LABELLED, text, "TAX_ID") if _digits(text[s.start : s.end]) >= 5
    ]
    found += _groups(_TAX_IN_LABELLED, text, "TAX_ID")
    found += _whole(_CIN, text, "TAX_ID")
    found += _whole(_UPI, text, "UPI")
    found += _whole(_IFSC, text, "BANK_CODE")
    found += _groups(_BIC_LABELLED, text, "BANK_CODE")
    found += _groups(_BLZ, text, "BANK_CODE")
    found += [
        s
        for s in _whole(_BIC11, text, "BANK_CODE")
        if text[s.start + 4 : s.start + 6] in _COUNTRIES
    ]
    found += _groups(_ACCT_LABELLED, text, "BANK_ACCT")
    found += _whole(_LONG_DIGITS, text, "BANK_ACCT")
    found += _whole(_ANY_DIGITS, text, "NUMBER")  # masked, never treated as a bank account
    found += [
        s for s in _whole(_PHONE_INTL, text, "PHONE") if 8 <= _digits(text[s.start : s.end]) <= 15
    ]
    found += [
        s
        for s in _groups(_PHONE_LABELLED, text, "PHONE")
        if 8 <= _digits(text[s.start : s.end]) <= 15
    ]
    found += _whole(_IN_MOBILE, text, "PHONE")
    found += [
        s for s in _whole(_PHONE_DOTTED, text, "PHONE") if _digits(text[s.start : s.end]) >= 9
    ]
    found += _groups(_PERSON_LABELLED, text, "PERSON")
    found += _groups(_REGARDS, text, "PERSON")
    found += _groups(_SIGNATORY_ABOVE, text, "PERSON")
    found += _groups(_ADDRESS_LABELLED, text, "ADDRESS")
    found += _whole(_STREET_EN, text, "ADDRESS")
    found += _whole(_STREET_DE, text, "ADDRESS")
    found += _whole(_PO_BOX, text, "ADDRESS")
    found += _indian_addresses(text)
    found = [_trim(text, s) for s in found]
    found = [s for s in found if s.end > s.start]
    # Existing tokens (in already-masked text) are never matched again.
    tokens = [(m.start(), m.end()) for m in _TOKEN.finditer(text)]
    found = [s for s in found if all(s.end <= a or s.start >= b for a, b in tokens)]
    spans = _resolve(found)
    return _resolve(spans + _repeats(text, spans, tokens))


def _trim(text: str, s: Span) -> Span:
    start, end = s.start, s.end
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    return Span(start, end, s.kind, s.labelled)


_TOKEN = re.compile(r"⟨[A-Z_]+_\d{1,4}⟩")


def _repeats(text: str, spans: list[Span], tokens: list[tuple[int, int]]) -> list[Span]:
    """A value found once is masked everywhere in the document, label or not."""
    out = []
    for s in spans:
        value = text[s.start : s.end]
        if len(value) < 4:
            continue
        for m in re.finditer(re.escape(value), text):
            if all(m.end() <= a or m.start() >= b for a, b in tokens):
                out.append(Span(m.start(), m.end(), s.kind, s.labelled))
    return out


def _resolve(spans: list[Span]) -> list[Span]:
    keep: list[Span] = []
    key = lambda s: (-(s.end - s.start), not s.labelled, _PRIORITY[s.kind], s.start)  # noqa: E731
    for s in sorted(spans, key=key):
        if all(s.end <= k.start or s.start >= k.end for k in keep):
            keep.append(s)
    return sorted(keep)
