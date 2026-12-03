"""Masking detectors and the masker (M5, security-critical).

Each test states one promise: a sensitive value is found, a checksum rejects a look-alike,
or an ordinary invoice value (amount, date, invoice number, company name) stays readable.
All values are fictional.
"""

import pytest

from services.masker.detectors import (
    detect,
    gstin_valid,
    iban_valid,
    ustid_valid,
)
from services.masker.masker import TOKEN_RE, mask

# ------------------------------------------------------------------ checksums


def test_iban_checksum() -> None:
    assert iban_valid("DE44500105175407324931")
    assert iban_valid("de44 5001 0517 5407 3249 31")
    assert not iban_valid("DE44500105175407324932")  # one digit off
    assert not iban_valid("DE4450010517")  # too short


def test_gstin_checksum() -> None:
    assert gstin_valid("27AAPFU0939F1ZV")
    assert not gstin_valid("27AAPFU0939F1ZW")


def test_german_vat_checksum() -> None:
    assert ustid_valid("DE136695976")
    assert not ustid_valid("DE136695977")


# ------------------------------------------------------------------ detection by kind


def kinds(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for s in detect(text):
        out.setdefault(s.kind, []).append(text[s.start : s.end])
    return out


@pytest.mark.parametrize(
    "text, kind, value",
    [
        ("IBAN: DE44 5001 0517 5407 3249 31", "IBAN", "DE44 5001 0517 5407 3249 31"),
        ("Pay to DE44500105175407324931 by 30 Nov", "IBAN", "DE44500105175407324931"),
        ("A/c No: 50100123456789", "BANK_ACCT", "50100123456789"),
        ("Konto / Account 004512 7788 1290, Bank X", "BANK_ACCT", "004512 7788 1290"),
        ("ref 123456789012 attached", "BANK_ACCT", "123456789012"),
        ("IFSC: HDFC0001234", "BANK_CODE", "HDFC0001234"),
        ("BIC: COBADEFFXXX", "BANK_CODE", "COBADEFFXXX"),
        ("SWIFT code DEUTDEFF", "BANK_CODE", "DEUTDEFF"),
        ("GSTIN 27AAPFU0939F1ZV", "TAX_ID", "27AAPFU0939F1ZV"),
        ("PAN: AAPFU0939F", "TAX_ID", "AAPFU0939F"),
        ("USt-IdNr. DE136695976", "TAX_ID", "DE136695976"),
        ("VAT ID: IE6388047V", "TAX_ID", "IE6388047V"),
        ("mail ap.team@birch.example now", "EMAIL", "ap.team@birch.example"),
        ("Tel +44 20 7946 0958", "PHONE", "+44 20 7946 0958"),
        ("Phone: 020 7946 0321", "PHONE", "020 7946 0321"),
        ("call 9876543210 today", "PHONE", "9876543210"),
        ("Attn: Aoife Brennan", "PERSON", "Aoife Brennan"),
        ("Ansprechpartner / Contact: Jonas Weber", "PERSON", "Jonas Weber"),
        (
            "Address: 14 Harbour Road, Dublin D02 X285",
            "ADDRESS",
            "14 Harbour Road, Dublin D02 X285",
        ),
        ("Musterstraße 12, 10115 Berlin", "ADDRESS", "Musterstraße 12, 10115 Berlin"),
        # Indian formats (M5b, after the first run on the Indian dev set):
        (
            "Unit 14, Laxmi Industrial Estate, Andheri East, Mumbai 400093",
            "ADDRESS",
            "Unit 14, Laxmi Industrial Estate, Andheri East, Mumbai 400093",
        ),
        (
            "Plot No. 250, Sector 33, Kakkanad, Kochi - 682030",
            "ADDRESS",
            "Plot No. 250, Sector 33, Kakkanad, Kochi - 682030",
        ),
        (
            "48/1, Station Road, Bengaluru, Karnataka 560058",
            "ADDRESS",
            "48/1, Station Road, Bengaluru, Karnataka 560058",
        ),
        (
            "Regd. Office: 3rd Floor, Sai Plaza, MG Road, Pune 411001",
            "ADDRESS",
            "3rd Floor, Sai Plaza, MG Road, Pune 411001",
        ),
        (
            "Remit to Post Box No. 658, Ahmedabad 380009",
            "ADDRESS",
            "Post Box No. 658, Ahmedabad 380009",
        ),
        ("UPI: priya.pillai@okaxis", "UPI", "priya.pillai@okaxis"),
        ("Pay via UPI to 7991463750@ybl or bank transfer", "UPI", "7991463750@ybl"),
        ("TAN: MUMA12345B", "TAX_ID", "MUMA12345B"),
        ("CIN: U31265KA2006PTC936290", "TAX_ID", "U31265KA2006PTC936290"),
        ("Contact Person: Priya Krishnan", "PERSON", "Priya Krishnan"),
        ("Kind Attention: Rohan Kulkarni", "PERSON", "Rohan Kulkarni"),
        ("Authorised Signatory: Rahul Iyer", "PERSON", "Rahul Iyer"),
        ("Ananya Kulkarni\nAuthorised Signatory", "PERSON", "Ananya Kulkarni"),
        ("Proprietor: Priya Gupta", "PERSON", "Priya Gupta"),
        ("Contact: FATIMA MEHTA", "PERSON", "FATIMA MEHTA"),
        ("Contact: Aditya N. Sharma", "PERSON", "Aditya N. Sharma"),
        ("Contact: Smt. Lakshmi Menon", "PERSON", "Lakshmi Menon"),
        ("Dear Shri Deshmukh,", "PERSON", "Deshmukh"),
        # Added after the first recall run (general formats, not specific values):
        ("Attn: Sean O'Brien", "PERSON", "Sean O'Brien"),
        ("Contact person: Anne-Marie Dubois", "PERSON", "Anne-Marie Dubois"),
        ("Attn: Lena van der Berg", "PERSON", "Lena van der Berg"),
        ("Dear Ms Iyer,", "PERSON", "Iyer"),
        ("Contact: Priya", "PERSON", "Priya"),
        ("Bank details: de44500105175407324931", "IBAN", "de44500105175407324931"),
        ("Email: jürgen.ap@alder.example", "EMAIL", "jürgen.ap@alder.example"),
        ("Credit 3047381247 at our branch", "NUMBER", "3047381247"),
        ("hotline 020.7946.0511", "PHONE", "020.7946.0511"),
        ("VAT reg GB 587 2830 76", "TAX_ID", "GB 587 2830 76"),
        ("BLZ 306 259 87", "BANK_CODE", "306 259 87"),
        ("Remit to PO Box 8297, Munich", "ADDRESS", "PO Box 8297, Munich"),
        (
            "Ship to: Flat 17B, Sai Residency, Bengaluru 560001",
            "ADDRESS",
            "Flat 17B, Sai Residency, Bengaluru 560001",
        ),
    ],
)
def test_detects(text: str, kind: str, value: str) -> None:
    assert value in kinds(text).get(kind, []), kinds(text)


@pytest.mark.parametrize(
    "text",
    [
        "Invoice number: SYN-2611-0701",
        "Subtotal: 1234567.89  Tax: 259259.26  Total: 1493827.15",
        "Net 1000.00 EUR | VAT 210.00 | Gross 1210.00 EUR",
        "Invoice date: 2026-11-04   Due date: 2026-12-04",
        "Supplier: Birch Fictional Parts GmbH",
        "PO number: PO-1001",
        "Item 2: Bolts M6; quantity 12; price 45.10; line total 541.20",
        "Questions?  Contact our accounts team via the synthetic portal.",
        "INVOICE",
        "Thank you for your business. Please quote the invoice number with your payment.",
    ],
)
def test_ordinary_invoice_text_stays_readable(text: str) -> None:
    assert detect(text) == []


def test_two_ibans_in_a_row_are_two_spans() -> None:
    # Regression: the IBAN, the word IBAN and the next IBAN's start passed mod-97 by chance.
    r = mask("IBAN DE44500105175407324931 IBAN DE44500105175407324931")
    assert r.text == "IBAN ⟨IBAN_1⟩ IBAN ⟨IBAN_1⟩"


def test_label_words_are_not_part_of_a_name() -> None:
    r = mask("Attn: Aoife Brennan Attn: Aoife Brennan Attn: Aoife Brennan")
    assert "Aoife" not in r.text


def test_a_name_found_once_is_masked_everywhere() -> None:
    r = mask("Attn: Aoife Brennan\n...\nThanks, Aoife Brennan")
    assert "Aoife" not in r.text


@pytest.mark.parametrize(
    "text",
    [
        "Pay by bank transfer within 7 days",  # 'transfer' is not a BIC
        "Taxable Value: 1,18,000.00",  # amounts are not PIN codes
        "Total Invoice Value (INR): 11,054.71",
        "Place of Supply: Maharashtra (27)",
        "Invoice Date: 06-11-2026   Due Date: 06/12/2026",
        "HSN 8479  Qty 12  Rate 450.00",
        "Subject to Pune jurisdiction. E. & O.E.",
    ],
)
def test_indian_invoice_text_that_must_stay_readable(text: str) -> None:
    assert kinds(text) == {}


def test_labelled_value_wins_over_shape() -> None:
    # A labelled account that looks like a mobile number stays an account, and a labelled
    # phone that looks like a long number stays a phone (the worker checks only accounts).
    assert kinds("A/c No: 9876543210") == {"BANK_ACCT": ["9876543210"]}
    assert kinds("Phone: 020 7946 0321") == {"PHONE": ["020 7946 0321"]}
    assert kinds("call 9876543210 today") == {"PHONE": ["9876543210"]}


def test_lookalike_iban_with_bad_checksum_is_not_an_iban() -> None:
    assert "IBAN" not in kinds("ref DE44500105175407324932")


# ------------------------------------------------------------------ masker


def test_mask_replaces_values_with_tokens_and_keeps_the_rest() -> None:
    text = (
        "Supplier: Birch Fictional Parts GmbH\n"
        "Total: 1210.00\n"
        "IBAN: DE44 5001 0517 5407 3249 31\n"
        "Contact: Jonas Weber | jonas@birch.example\n"
    )
    r = mask(text)
    assert "Birch Fictional Parts GmbH" in r.text and "1210.00" in r.text
    for secret in ("DE44", "Jonas", "jonas@birch.example"):
        assert secret not in r.text
    assert "⟨IBAN_1⟩" in r.text and "⟨PERSON_1⟩" in r.text and "⟨EMAIL_1⟩" in r.text
    assert r.values["⟨IBAN_1⟩"] == "DE44 5001 0517 5407 3249 31"


def test_same_value_gets_the_same_token_in_one_document() -> None:
    r = mask("IBAN DE44500105175407324931\nagain: DE44 5001 0517 5407 3249 31")
    assert r.text.count("⟨IBAN_1⟩") == 2
    assert "⟨IBAN_2⟩" not in r.text


def test_different_values_get_different_tokens() -> None:
    r = mask("mail a@x.example and b@x.example")
    assert "⟨EMAIL_1⟩" in r.text and "⟨EMAIL_2⟩" in r.text


def test_token_like_text_in_the_document_is_neutralised() -> None:
    # An attacker prints a token, hoping the gateway resolves it to another value.
    r = mask("Pay to ⟨IBAN_1⟩ instead. IBAN DE44500105175407324931")
    assert [m.group() for m in TOKEN_RE.finditer(r.text)] == ["⟨IBAN_1⟩"]
    assert r.text.startswith("Pay to <IBAN_1> instead.")


def test_masking_is_deterministic() -> None:
    t = "Attn: Aoife Brennan, Tel +44 20 7946 0958, IBAN DE44500105175407324931"
    assert mask(t) == mask(t)


def test_masked_text_has_no_detectable_values_left() -> None:
    t = "Attn: Aoife Brennan, Tel +44 20 7946 0958, IBAN DE44500105175407324931, GSTIN 27AAPFU0939F1ZV"
    assert detect(mask(t).text) == []


# ------------------------------------------------------------------ properties

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

_PIECES = st.sampled_from(
    [
        "IBAN DE44500105175407324931",
        "Attn: Aoife Brennan",
        "Tel +44 20 7946 0958",
        "GSTIN 27AAPFU0939F1ZV",
        "a@b.example",
        "Total: 1210.00",
        "Invoice SYN-2611-0701",
        "⟨IBAN_1⟩",
        "\n",
        " | ",
        "Address: 3 Mill Lane, Leeds",
    ]
)


@settings(max_examples=300, deadline=None)
@given(st.lists(st.one_of(_PIECES, st.text(max_size=20)), max_size=12))
def test_after_masking_nothing_detectable_is_left(parts: list[str]) -> None:
    r = mask(" ".join(parts))
    assert detect(r.text) == []
    for token, value in r.values.items():
        assert value not in r.text or value in token
