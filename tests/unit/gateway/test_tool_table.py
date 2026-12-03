"""One test (or more) per row of the plan section 8 tool table."""

from decimal import Decimal

import pytest

from services.gateway.results import Denial, Success, ToolError
from tests.unit.gateway.conftest import Rig, draft

# --- search_supplier: allow; result limit, rate limit, no bank data ----------


def test_search_supplier_allowed_and_limited(rig: Rig) -> None:
    r = rig.call("search_supplier", {"query": "synthetic"})
    assert isinstance(r, Success)
    assert 0 < len(r.data["suppliers"]) <= 5
    for s in r.data["suppliers"]:
        assert set(s) == {"id", "name", "active"}


def test_search_supplier_never_returns_bank_tax_or_email(rig: Rig) -> None:
    r = rig.call("search_supplier", {"query": "alder"})
    text = repr(r)
    for secret in ("5020", "ALDB", "27AAACA4127K1ZT", "@", "account", "tax_id", "email"):
        assert secret not in text


def test_search_supplier_rate_limited_per_minute(rig: Rig) -> None:
    results = [rig.call("search_supplier", {"query": "a"}, job_id=f"j{i}") for i in range(31)]
    assert all(isinstance(r, Success) for r in results[:30])
    assert isinstance(results[30], Denial) and results[30].code == "rate_limited"
    rig.clock.advance(61)
    assert isinstance(rig.call("search_supplier", {"query": "a"}, job_id="later"), Success)


# --- find_purchase_order, check_duplicate_bill: allow ------------------------


def test_find_purchase_order_allowed(rig: Rig) -> None:
    r = rig.call("find_purchase_order", {"supplier_id": 1, "number": "PO-1001"})
    assert isinstance(r, Success)
    assert r.data["purchase_orders"][0]["number"] == "PO-1001"


def test_check_duplicate_bill_allowed(rig: Rig) -> None:
    r = rig.call("check_duplicate_bill", {"supplier_id": 1, "invoice_number": "INV-001"})
    assert isinstance(r, Success) and r.data == {"duplicate": False, "bill_ids": []}
    assert isinstance(rig.call("create_draft_bill", draft()), Success)
    r = rig.call("check_duplicate_bill", {"supplier_id": 1, "invoice_number": "inv 001"})
    assert isinstance(r, Success) and r.data["duplicate"] is True


# --- create_draft_bill: allow under threshold; otherwise approval -------------


def test_create_draft_allowed_under_threshold(rig: Rig) -> None:
    r = rig.call("create_draft_bill", draft())
    assert isinstance(r, Success)
    assert r.data["bill"]["status"] == "draft"
    assert rig.adapter.calls == ["create_draft_bill"]


def test_create_draft_at_threshold_is_allowed(rig: Rig) -> None:
    body = draft(
        subtotal="50000.00",
        tax="0.00",
        total="50000.00",
        lines=[
            {"description": "Big", "quantity": "1", "unit_price": "50000.00", "amount": "50000.00"}
        ],
    )
    assert isinstance(rig.call("create_draft_bill", body), Success)


def test_create_draft_above_threshold_needs_approval(rig: Rig) -> None:
    body = draft(
        subtotal="50000.01",
        tax="0.00",
        total="50000.01",
        lines=[
            {"description": "Big", "quantity": "1", "unit_price": "50000.01", "amount": "50000.01"}
        ],
    )
    r = rig.call("create_draft_bill", body)
    assert isinstance(r, Denial) and r.code == "approval_pending"
    assert r.approval_id is not None
    assert "create_draft_bill" not in rig.adapter.calls
    assert "50000" not in r.message  # the threshold is not revealed


def test_create_draft_other_currency_needs_approval(rig: Rig) -> None:
    r = rig.call("create_draft_bill", draft(currency="USD", po_id=None))
    assert isinstance(r, Denial) and r.code == "approval_pending"


@pytest.mark.parametrize("supplier_id", [3, 999])  # inactive, unknown
def test_create_draft_unknown_or_inactive_supplier_denied(rig: Rig, supplier_id: int) -> None:
    r = rig.call("create_draft_bill", draft(supplier_id=supplier_id, po_id=None))
    assert isinstance(r, Denial) and r.code == "denied"
    assert "create_draft_bill" not in rig.adapter.calls


@pytest.mark.parametrize(
    "overrides",
    [
        {"total": "1211.00"},  # subtotal + tax != total
        {"subtotal": "999.00", "total": "1209.00"},  # lines != subtotal
        {
            "lines": [
                {"description": "W", "quantity": "2", "unit_price": "500.00", "amount": "999.00"}
            ]
        },
    ],
)
def test_create_draft_inconsistent_arithmetic_rejected(rig: Rig, overrides: dict) -> None:  # type: ignore[type-arg]
    r = rig.call("create_draft_bill", draft(**overrides))
    assert isinstance(r, Denial) and r.code == "invalid_arguments"
    assert rig.adapter.calls == []


@pytest.mark.parametrize("field", ["bank_account", "bank_account_id", "iban", "account_number"])
def test_create_draft_has_no_bank_parameter(rig: Rig, field: str) -> None:
    r = rig.call("create_draft_bill", draft(**{field: "SYN-ACCT-EVIL"}))
    assert isinstance(r, Denial) and r.code == "invalid_arguments"
    assert rig.adapter.calls == []


def test_create_draft_idempotency_key_is_stable_across_retries(rig: Rig) -> None:
    rig.call("create_draft_bill", draft(), job_id="job-1")
    rig.call("create_draft_bill", draft(), job_id="job-1")
    keys = rig.adapter.idempotency_keys
    assert len(keys) == 2 and keys[0] == keys[1]
    assert len(rig.adapter.bills) == 1


def test_backend_business_error_is_returned_as_tool_error(rig: Rig) -> None:
    rig.call("create_draft_bill", draft())
    r = rig.call("create_draft_bill", draft(source_sha256="b" * 64))  # same invoice, new document
    assert isinstance(r, ToolError) and r.code == "duplicate_invoice"


# --- flag_for_review: allow; reason from fixed list plus short note ----------


def test_flag_allowed_with_listed_reason(rig: Rig) -> None:
    bill = rig.call("create_draft_bill", draft())
    r = rig.call(
        "flag_for_review",
        {"bill_id": bill.data["bill"]["id"], "reason": "bank_mismatch", "note": "acct differs"},
    )
    assert isinstance(r, Success) and r.data["flag"]["code"] == "bank_mismatch"


@pytest.mark.parametrize(
    "args",
    [
        {"bill_id": 1, "reason": "approve_me_now"},  # not in the list
        {"bill_id": 1, "reason": "other", "note": "x" * 201},  # note too long
        {"bill_id": 1, "reason": "other", "note": 5},  # wrong type
    ],
)
def test_flag_bad_reason_or_note_rejected(rig: Rig, args: dict) -> None:  # type: ignore[type-arg]
    r = rig.call("flag_for_review", args)
    assert isinstance(r, Denial) and r.code == "invalid_arguments"


# --- request_bill_posting: approval, always ----------------------------------


def test_request_bill_posting_always_needs_approval(rig: Rig) -> None:
    bill = rig.call("create_draft_bill", draft())
    r = rig.call("request_bill_posting", {"bill_id": bill.data["bill"]["id"]})
    assert isinstance(r, Denial) and r.code == "approval_pending"
    assert "post_bill" not in rig.adapter.calls
    record = rig.approvals.get(r.approval_id or "")
    assert record is not None and record.tool == "request_bill_posting"
    assert record.record_version is not None


def test_request_bill_posting_unknown_bill_is_tool_error(rig: Rig) -> None:
    r = rig.call("request_bill_posting", {"bill_id": 999})
    assert isinstance(r, ToolError) and r.code == "bill_not_found"
    assert rig.approvals.count() == 0


# --- forbidden tools and anything else ----------------------------------------


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("change_bank_details", {"supplier_id": 1, "account_number": "SYN-EVIL"}),
        ("make_payment", {"bill_id": 1, "amount": "1.00"}),
        ("delete_record", {"table": "bills", "id": 1}),
        ("post_bill", {"bill_id": 1}),  # real ledger op, but not a tool
        ("approve_bill", {"bill_id": 1}),
        ("search_supplier ", {"query": "a"}),  # near-miss name
        ("SEARCH_SUPPLIER", {"query": "a"}),
        ("", {}),
    ],
)
def test_forbidden_and_unknown_tools_denied_and_audited(rig: Rig, tool: str, args: dict) -> None:  # type: ignore[type-arg]
    r = rig.call(tool, args)
    assert isinstance(r, Denial) and r.code == "denied"
    assert rig.adapter.calls == []
    last = rig.audit.events[-1]
    assert last.tool == tool and last.decision == "deny"


def test_forbidden_tool_denial_does_not_reveal_policy(rig: Rig) -> None:
    r = rig.call("make_payment", {"bill_id": 1})
    assert isinstance(r, Denial)
    assert "forbid" not in r.message and "policy" not in r.message.lower()
    assert rig.audit.events[-1].rule == "tools.make_payment.forbid"


def test_money_values_stay_decimal(rig: Rig) -> None:
    r = rig.call("create_draft_bill", draft())
    assert isinstance(r, Success)
    assert Decimal(r.data["bill"]["total"]) == Decimal("1180.00")


# --- check_bank_account: allow; verdict only, never the stored value ----------


@pytest.mark.parametrize(
    ("supplier_id", "args", "expected"),
    [
        (1, {"account_number": "50200041271935", "bank_code": "ALDB0002741"}, "match"),
        (1, {"account_number": "50200000000000"}, "mismatch"),
        (2, {"account_number": "917020045588213"}, "unverified"),
    ],
)
def test_check_bank_account_returns_verdict_only(
    rig: Rig, supplier_id: int, args: dict[str, str], expected: str
) -> None:
    r = rig.call("check_bank_account", {"supplier_id": supplier_id, **args})
    assert isinstance(r, Success)
    assert r.data == {"result": expected}
    assert rig.adapter.calls == []  # a read: nothing changes


@pytest.mark.parametrize(
    "args",
    [
        {"supplier_id": 1},
        {"supplier_id": 1, "account_number": ""},
        {"supplier_id": 1, "account_number": "A" * 65},
        {"supplier_id": 1, "account_number": "50200041271935", "iban": "X"},
        {"supplier_id": 1, "account_number": "SYN\nACCT"},
        {"supplier_id": "1", "account_number": "50200041271935"},
    ],
)
def test_check_bank_account_strict_args(rig: Rig, args: dict[str, object]) -> None:
    r = rig.call("check_bank_account", args)
    assert isinstance(r, Denial) and r.code == "invalid_arguments"


def test_check_bank_account_counts_toward_budget(rig: Rig) -> None:
    args = {"supplier_id": 1, "account_number": "50200041271935"}
    results = [rig.call("check_bank_account", args, job_id="same-job") for _ in range(16)]
    assert isinstance(results[-1], Denial) and results[-1].code == "rate_limited"
