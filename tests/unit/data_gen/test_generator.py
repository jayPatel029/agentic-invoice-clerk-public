"""Synthetic Indian invoices: deterministic, arithmetic and GST consistent, holdout split,
scans have no text, one foreign layout (D-057, D-059)."""

import json
from decimal import Decimal
from pathlib import Path

import pypdf
import pytest

from data_gen.invoices.generator import (
    DRAFTED,
    HOLDOUT_LAYOUTS,
    Invoice,
    amount_in_words,
    generate,
    inr,
)


@pytest.fixture(scope="module")
def made(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, list[Invoice]]:
    out = tmp_path_factory.mktemp("inv")
    return out, generate(out, count=22, seed=7)


def test_deterministic(made: tuple[Path, list[Invoice]], tmp_path: Path) -> None:
    _, first = made
    again = generate(tmp_path, count=22, seed=7)
    assert [i.invoice_number for i in again] == [i.invoice_number for i in first]
    assert [i.total for i in again] == [i.total for i in first]
    assert [i.sha256 for i in again] == [i.sha256 for i in first]  # identical bytes


def test_every_variant_present(made: tuple[Path, list[Invoice]]) -> None:
    assert {i.variant for i in made[1]} >= {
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
    }


def test_arithmetic_holds_except_for_the_arithmetic_variant(
    made: tuple[Path, list[Invoice]],
) -> None:
    for inv in made[1]:
        lines = sum(Decimal(ln.amount) for ln in inv.lines)
        for ln in inv.lines:
            assert Decimal(ln.quantity) * Decimal(ln.unit_price) == Decimal(ln.amount)
        assert lines == Decimal(inv.subtotal)
        ok = Decimal(inv.subtotal) + Decimal(inv.tax) == Decimal(inv.total)
        assert ok == (inv.variant != "arithmetic_error"), inv.file


def test_gst_is_consistent_except_for_the_gst_variant(made: tuple[Path, list[Invoice]]) -> None:
    for inv in made[1]:
        if inv.variant == "foreign":
            assert inv.currency == "EUR" and inv.layout == "F"
            continue
        assert inv.currency == "INR"
        cgst, sgst, igst = Decimal(inv.cgst), Decimal(inv.sgst), Decimal(inv.igst)
        assert cgst + sgst + igst == Decimal(inv.tax)
        same_state = inv.supplier_state == "27"
        assert (igst == 0) == same_state, inv.file  # within Maharashtra: CGST + SGST
        assert (cgst == sgst) == (inv.variant != "gst_mismatch"), inv.file


@pytest.mark.parametrize(
    ("amount", "grouped"),
    [("999.00", "999.00"), ("1180.00", "1,180.00"), ("118000.00", "1,18,000.00"),
     ("12345678.50", "1,23,45,678.50")],
)  # fmt: skip
def test_indian_digit_grouping(amount: str, grouped: str) -> None:
    assert inr(amount) == grouped


def test_amount_in_words() -> None:
    assert amount_in_words("1180.00") == "Rupees One Thousand One Hundred Eighty Only"
    assert amount_in_words("7080050.25") == (
        "Rupees Seventy Lakh Eighty Thousand Fifty and Paise Twenty Five Only"
    )


def test_duplicates_copy_an_earlier_drafted_invoice(made: tuple[Path, list[Invoice]]) -> None:
    invs = made[1]
    for i, inv in enumerate(invs):
        if inv.variant == "duplicate":
            sources = [
                p
                for p in invs[:i]
                if p.invoice_number == inv.invoice_number and p.variant in DRAFTED
            ]
            assert sources and sources[0].supplier_key == inv.supplier_key


def test_holdout_split_and_ground_truth(made: tuple[Path, list[Invoice]]) -> None:
    out, invs = made
    hold = json.loads((out / "holdout" / "ground_truth.json").read_text())
    dev = json.loads((out / "dev" / "ground_truth.json").read_text())
    assert {r["layout"] for r in hold} <= set(HOLDOUT_LAYOUTS)
    assert not {r["layout"] for r in dev} & set(HOLDOUT_LAYOUTS)
    assert len(hold) + len(dev) == len(invs)


def test_text_layer_present_except_scans(made: tuple[Path, list[Invoice]]) -> None:
    out, invs = made
    for inv in invs:
        split = "holdout" if inv.layout in HOLDOUT_LAYOUTS else "dev"
        text = pypdf.PdfReader(out / split / inv.file).pages[0].extract_text() or ""
        if inv.variant == "scanned":
            assert inv.invoice_number not in text
        else:
            assert inv.invoice_number in text
            assert inv.total in text or inr(inv.total) in text  # layouts A and D group digits


def test_marked_synthetic(made: tuple[Path, list[Invoice]]) -> None:
    out, invs = made
    inv = next(i for i in invs if i.variant == "clean")
    split = "holdout" if inv.layout in HOLDOUT_LAYOUTS else "dev"
    assert (
        "SYNTHETIC TEST DOCUMENT" in pypdf.PdfReader(out / split / inv.file).pages[0].extract_text()
    )
