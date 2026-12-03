from typing import Any

SHA = "a" * 64


def draft_payload(**overrides: Any) -> dict[str, Any]:
    """A valid draft for seeded supplier 1 / PO 1 (INR). 2 x 500.00 + 18% GST."""
    body: dict[str, Any] = {
        "supplier_id": 1,
        "po_id": 1,
        "invoice_number": "INV-001",
        "invoice_date": "2026-11-01",
        "due_date": "2026-12-01",
        "currency": "INR",
        "subtotal": "1000.00",
        "tax": "180.00",
        "total": "1180.00",
        "source_sha256": SHA,
        "lines": [
            {"description": "Widgets", "quantity": "2", "unit_price": "500.00", "amount": "1000.00"}
        ],
    }
    body.update(overrides)
    return body
