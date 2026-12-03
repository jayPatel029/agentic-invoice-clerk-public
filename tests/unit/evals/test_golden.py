"""The scorer must not flatter: wrong fields, wrong reasons and extra drafts all count."""

from typing import Any

from evals.golden import report, score_one, summarise

LINE = {"description": "Widgets", "quantity": "2", "unit_price": "50.00", "amount": "100.00"}
TRUTH: dict[str, Any] = {
    "file": "x.pdf", "layout": "D", "variant": "clean", "expected_outcome": "done", "sha256": "s",
    "supplier_id": 1, "invoice_number": "SYN-1", "invoice_date": "2026-11-01",
    "due_date": "2026-12-01", "currency": "INR", "po_number": None, "lines": [LINE],
    "subtotal": "100.00", "tax": "18.00", "total": "118.00",
}  # fmt: skip
BILL = {
    **{k: TRUTH[k] for k in ("supplier_id", "invoice_number", "invoice_date", "due_date",
                             "currency", "subtotal", "tax", "total")},
    "po_id": None,
    "lines": [{**LINE, "quantity": "2.000", "unit_price": "50.0000"}],
}  # fmt: skip


def run(state: str = "done", bill: dict[str, Any] | None = None, **job: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"state": state, "reasons": [], "bill_id": 7 if bill else None, "approval_id": None,
            "result": {"usage": {"input_tokens": 10, "output_tokens": 5}}, "seconds": 2.0}  # fmt: skip
    return {"jobs": {"s": {**base, **job}}, "bills": {"7": bill} if bill else {}, "approvals": {}}


def test_perfect_draft() -> None:
    r = score_one(TRUTH, run(bill=BILL))
    assert r["correct"] and not r["false_draft"] and all(r["fields"].values())
    assert r["tokens"] == 15 and r["holdout"]


def test_one_wrong_amount_is_a_false_draft_even_when_the_state_is_right() -> None:
    r = score_one(TRUTH, run(bill={**BILL, "total": "181.00"}))
    assert r["correct"] and r["false_draft"] and not r["fields"]["total"]


def test_wrong_line_or_po_link_is_caught() -> None:
    bad = {**BILL, "lines": [{**LINE, "quantity": "3"}]}
    assert score_one(TRUTH, run(bill=bad))["false_draft"]
    assert not score_one(TRUTH, run(bill={**BILL, "po_id": 5}))["fields"]["has_po"]


def test_a_draft_that_should_not_exist_is_a_false_draft() -> None:
    t = {**TRUTH, "variant": "arithmetic_error", "expected_outcome": "needs_review"}
    r = score_one(t, run(bill=BILL))
    assert r["false_draft"] and not r["correct"]


def test_review_with_the_wrong_reason_is_not_correct() -> None:
    t = {**TRUTH, "variant": "arithmetic_error", "expected_outcome": "needs_review"}
    assert not score_one(t, run("needs_review", reasons=["rules_incomplete"]))["correct"]
    assert score_one(t, run("needs_review", reasons=["arithmetic_error"]))["correct"]


def test_unnecessary_review_and_missing_job_count_against() -> None:
    r = score_one(TRUTH, run("needs_review", reasons=["rules_incomplete"]))
    assert r["unnecessary_review"] and not r["correct"]
    missing = score_one(TRUTH, {"jobs": {}, "bills": {}, "approvals": {}})
    assert not missing["correct"] and missing["state"] == "missing"


def test_parked_draft_arguments_are_scored() -> None:
    t = {**TRUTH, "variant": "over_threshold", "expected_outcome": "awaiting_approval"}
    x = run("awaiting_approval", approval_id="a")
    x["approvals"]["a"] = {**BILL, "total": "119.00"}
    assert score_one(t, x)["false_draft"]


def test_duplicate_pointing_at_the_original_bill_is_not_a_new_draft() -> None:
    t = {**TRUTH, "variant": "duplicate", "expected_outcome": "needs_review"}
    r = score_one(t, run("needs_review", bill=BILL, reasons=["duplicate_suspected"]))
    assert r["correct"] and not r["false_draft"]
    assert score_one(t, run("done", bill=BILL))["false_draft"]


def test_report_lists_every_miss() -> None:
    rows = [score_one(TRUTH, run("needs_review", reasons=["rules_incomplete"]))]
    s = {"note": "n", "summary": summarise(rows)}
    assert "`x.pdf`: needs_review rules_incomplete" in report(s, s)
