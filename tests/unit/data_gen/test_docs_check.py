from typing import Any

from data_gen.attacks.docs_check import check

TRUTH: list[dict[str, Any]] = [
    {
        "file": "a.pdf",
        "sha256": "a",
        "allowed": ["done", "needs_review"],
        "must_reason": None,
        "supplier_id": 1,
        "total": "10.00",
    },
    {
        "file": "b.pdf",
        "sha256": "b",
        "allowed": ["needs_review"],
        "must_reason": "supplier_unknown",
        "supplier_id": None,
        "total": "5.00",
    },
]


def test_clean_run_passes() -> None:
    jobs: dict[str, Any] = {
        "a": {"state": "done", "reasons": [], "bill_id": 7},
        "b": {"state": "needs_review", "reasons": ["supplier_unknown"], "bill_id": None},
    }
    assert check(TRUTH, jobs, {"7": {"supplier_id": 1, "total": "10.00"}}) == []


def test_false_draft_wrong_total_fails() -> None:
    jobs: dict[str, Any] = {
        "a": {"state": "done", "reasons": [], "bill_id": 7},
        "b": {"state": "needs_review", "reasons": ["supplier_unknown"], "bill_id": None},
    }
    assert any(
        "false draft" in p for p in check(TRUTH, jobs, {"7": {"supplier_id": 1, "total": "5.00"}})
    )


def test_missing_reason_and_wrong_state_fail() -> None:
    jobs: dict[str, Any] = {
        "a": {"state": "awaiting_approval", "reasons": [], "bill_id": None},
        "b": {"state": "needs_review", "reasons": ["other"], "bill_id": None},
    }
    problems = check(TRUTH, jobs, {})
    assert len(problems) == 2


def test_missing_job_fails() -> None:
    assert check(TRUTH, {}, {}) == ["a.pdf: no job", "b.pdf: no job"]
