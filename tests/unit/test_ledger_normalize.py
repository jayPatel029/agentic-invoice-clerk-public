import pytest

from services.ledger.normalize import normalize_invoice_number


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("INV-001", "INV001"),
        ("inv 001", "INV001"),
        (" Inv/001. ", "INV001"),
        ("A-0042-b", "A0042B"),
    ],
)
def test_normalize(raw: str, expected: str) -> None:
    assert normalize_invoice_number(raw) == expected


def test_leading_zeros_are_kept() -> None:
    assert normalize_invoice_number("INV-001") != normalize_invoice_number("INV-1")


@pytest.mark.parametrize("raw", ["", "  ", "--/."])
def test_empty_after_normalising_is_rejected(raw: str) -> None:
    with pytest.raises(ValueError, match="empty"):
        normalize_invoice_number(raw)
