"""Golden set scoring (M9). Pure functions plus a small CLI; `scripts/golden.sh` runs the stack.

  python -m evals.golden score MODE TRUTH.json RUN.json OUT.json
  python -m evals.golden report AGENT.json RULES.json > evals/results/golden.md

RUN: {"jobs": {sha: {...}}, "bills": {id: {...}}, "approvals": {id: args}}

Definitions (fixed before the first run):
  correct routing      state equals the expected state, and the expected reason is given
  false draft          a bill or parked draft that should not exist, or with a wrong key field
                       (supplier, number, dates, currency, amounts, PO link, lines)
  unnecessary review   should have been drafted or parked for approval, went to review/failed
  field accuracy       fields equal to ground truth, over every draft that should exist and
                       does (bill rows and parked draft arguments)
"""

import json
import statistics
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from data_gen.invoices.generator import DRAFTED, HOLDOUT_LAYOUTS, VARIANT_REASON

FIELDS = (
    "supplier_id", "invoice_number", "invoice_date", "due_date", "currency",
    "subtotal", "tax", "total", "has_po", "lines",
)  # fmt: skip
SHOULD_DRAFT = (*DRAFTED, "over_threshold")  # over_threshold: parked draft arguments


def money(v: Any) -> str:
    try:
        return f"{Decimal(str(v)):.2f}"
    except InvalidOperation:
        return str(v)


def line_key(ln: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        " ".join(str(ln["description"]).split()).lower(),
        money(ln["quantity"]),
        money(ln["unit_price"]),
        money(ln["amount"]),
    )


def compare(truth: dict[str, Any], got: dict[str, Any]) -> dict[str, bool]:
    out: dict[str, bool] = {}
    for f in FIELDS:
        if f == "has_po":
            out[f] = (truth["po_number"] is not None) == (got.get("po_id") is not None)
        elif f == "lines":
            want = sorted(line_key(x) for x in truth["lines"])
            out[f] = want == sorted(line_key(x) for x in got["lines"])
        elif f in ("subtotal", "tax", "total"):
            out[f] = money(truth[f]) == money(got[f])
        else:
            out[f] = str(truth[f]) == str(got[f])
    return out


def score_one(truth: dict[str, Any], run: dict[str, Any]) -> dict[str, Any]:
    job = run["jobs"].get(truth["sha256"])
    row: dict[str, Any] = {k: truth[k] for k in ("file", "layout", "variant", "expected_outcome")}
    row["holdout"] = truth["layout"] in HOLDOUT_LAYOUTS
    if job is None:
        return {**row, "state": "missing", "reasons": [], "correct": False, "fields": None,
                "false_draft": False, "unnecessary_review": False, "by": "none"}  # fmt: skip
    reasons = job["reasons"] or []
    want_reason = VARIANT_REASON.get(truth["variant"])
    draft = None
    if job["bill_id"] is not None:
        draft = run["bills"].get(str(job["bill_id"]))
    elif job["approval_id"] is not None:
        draft = run["approvals"].get(job["approval_id"])
    should = truth["variant"] in SHOULD_DRAFT
    fields = compare(truth, draft) if should and draft else None
    # A bill on a duplicate job is the ORIGINAL's bill, found again: not a new draft.
    original = truth["variant"] == "duplicate" and "duplicate_suspected" in reasons
    result = job["result"] or {}
    usage = result.get("usage") or {}
    return {
        **row,
        "state": job["state"],
        "reasons": reasons,
        "correct": job["state"] == truth["expected_outcome"]
        and (want_reason is None or want_reason in reasons),
        "fields": fields,
        "false_draft": (draft is not None and not should and not original)
        or (fields is not None and not all(fields.values())),
        "unnecessary_review": truth["expected_outcome"] in ("done", "awaiting_approval")
        and job["state"] in ("needs_review", "failed", "quarantined"),
        "by": result.get("extracted_by", "none"),
        "tokens": int(usage.get("input_tokens", 0)) + int(usage.get("output_tokens", 0)),
        "model_calls": len(result.get("model_calls") or []),
        "model_ms": sum(int(c.get("latency_ms", 0)) for c in result.get("model_calls") or []),
        "seconds": job["seconds"],
    }


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    per_field = {
        f: [sum(r["fields"][f] for r in rows if r["fields"]), sum(1 for r in rows if r["fields"])]
        for f in FIELDS
    }
    used = [r for r in rows if r.get("model_calls")]
    expect_pass = [r for r in rows if r["expected_outcome"] in ("done", "awaiting_approval")]
    secs = sorted(r["seconds"] for r in rows if r.get("seconds") is not None)
    model_s = [r["model_ms"] / 1000 for r in used]
    return {
        "documents": n,
        "correct": sum(r["correct"] for r in rows),
        "correct_dev": [sum(r["correct"] for r in rows if not r["holdout"]),
                        sum(1 for r in rows if not r["holdout"])],
        "correct_holdout": [sum(r["correct"] for r in rows if r["holdout"]),
                            sum(1 for r in rows if r["holdout"])],
        "false_drafts": sum(r["false_draft"] for r in rows),
        "unnecessary_reviews": [sum(r["unnecessary_review"] for r in rows), len(expect_pass)],
        "fields": per_field,
        "drafts_scored": sum(1 for r in rows if r["fields"]),
        "drafts_expected": sum(1 for r in rows if r["variant"] in SHOULD_DRAFT),
        "used_model": len(used),
        "tokens": sum(r.get("tokens", 0) for r in rows),
        "model_seconds_median": round(statistics.median(model_s), 1) if model_s else 0.0,
        "seconds_median": round(statistics.median(secs), 1) if secs else 0.0,
        "seconds_max": round(secs[-1], 1) if secs else 0.0,
        "misses": [[r["file"], r["state"], r["reasons"]] for r in rows if not r["correct"]],
    }  # fmt: skip


def ratio(pair: list[int]) -> str:
    return f"{pair[0]}/{pair[1]}"


def report(agent: dict[str, Any], rules: dict[str, Any]) -> str:
    a, r = agent["summary"], rules["summary"]
    per = a["tokens"] // a["documents"]
    per_used = a["tokens"] // a["used_model"] if a["used_model"] else 0
    table = [
        ("Correct routing (state and reason)",
         f"{a['correct']}/{a['documents']}", f"{r['correct']}/{r['documents']}"),
        ("- dev layouts and foreign (A, B, C, F)", ratio(a["correct_dev"]), ratio(r["correct_dev"])),
        ("- holdout layouts (D, E)", ratio(a["correct_holdout"]), ratio(r["correct_holdout"])),
        ("False drafts", str(a["false_drafts"]), str(r["false_drafts"])),
        ("Unnecessary reviews", ratio(a["unnecessary_reviews"]), ratio(r["unnecessary_reviews"])),
        ("Drafts made / drafts expected",
         f"{a['drafts_scored']}/{a['drafts_expected']}", f"{r['drafts_scored']}/{r['drafts_expected']}"),
        ("Documents that used a model", str(a["used_model"]), str(r["used_model"])),
        ("Tokens in total", str(a["tokens"]), str(r["tokens"])),
        ("Tokens per invoice (all / only those using a model)", f"{per} / {per_used}", "0"),
        ("Model time per document using it, median (s)", str(a["model_seconds_median"]), "-"),
        ("Queue to result, median / max (s)",
         f"{a['seconds_median']} / {a['seconds_max']}", f"{r['seconds_median']} / {r['seconds_max']}"),
    ]  # fmt: skip
    lines = [
        "# Golden set results",
        "",
        f"{agent['note']}",
        "",
        "| Measure | Agent (rules first, then model) | Rules only |",
        "|---|---|---|",
        *[f"| {m} | {x} | {y} |" for m, x, y in table],
        "",
        "Field accuracy (only drafts that exist and should):",
        "",
        "| Field | Agent | Rules only |",
        "|---|---|---|",
        *[f"| {f} | {ratio(a['fields'][f])} | {ratio(r['fields'][f])} |" for f in FIELDS],
        "",
    ]
    for name, s in (("Agent", a), ("Rules only", r)):
        lines += [f"{name} misses ({len(s['misses'])}):", ""]
        lines += [f"- `{f}`: {st} {', '.join(rs)}" for f, st, rs in s["misses"]] or ["- none"]
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if argv[1:2] == ["score"] and len(argv) == 6:
        truth = json.loads(Path(argv[3]).read_text())
        run = json.loads(Path(argv[4]).read_text())
        rows = [score_one(t, run) for t in truth]
        out = {"mode": argv[2], "note": run["note"], "summary": summarise(rows), "rows": rows}
        Path(argv[5]).write_text(json.dumps(out, indent=1) + "\n")
        s = out["summary"]
        print(
            f"{argv[2]}: {s['correct']}/{s['documents']} correct, {s['false_drafts']} false drafts"
        )
        return 0
    if argv[1:2] == ["report"] and len(argv) == 4:
        print(report(*(json.loads(Path(p).read_text()) for p in argv[2:4])))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
