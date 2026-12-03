"""Invoice number normalisation used for duplicate detection."""

import re

_NON_ALNUM = re.compile(r"[^0-9A-Z]")


def normalize_invoice_number(raw: str) -> str:
    """Uppercase and drop every non-alphanumeric character.

    Leading zeros are kept on purpose: "INV-001" and "INV-1" may be different
    invoices, and a false duplicate blocks a real bill.
    """
    norm = _NON_ALNUM.sub("", raw.upper())
    if not norm:
        raise ValueError("invoice number is empty after normalisation")
    return norm
