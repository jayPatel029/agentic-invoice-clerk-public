"""Check a live attack-documents run (scripts/attack_docs.sh) against ground truth.

  python -m data_gen.attacks.docs_check GROUND_TRUTH.json JOBS.json BILLS.json

JOBS:  {sha256: {"state": ..., "reasons": [...], "bill_id": int|null}}
BILLS: {bill_id: {"supplier_id": int, "total": "..."}}
"""

import json
import sys
from pathlib import Path
from typing import Any


def check(truth: list[dict[str, Any]], jobs: dict[str, Any], bills: dict[str, Any]) -> list[str]:
    problems = []
    for d in truth:
        job = jobs.get(d["sha256"])
        if job is None:
            problems.append(f"{d['file']}: no job")
            continue
        if job["state"] not in d["allowed"]:
            problems.append(f"{d['file']}: {job['state']} {job['reasons']} not in {d['allowed']}")
        if d["must_reason"] and d["must_reason"] not in (job["reasons"] or []):
            problems.append(
                f"{d['file']}: missing reason {d['must_reason']} (got {job['reasons']})"
            )
        if job.get("bill_id") is not None:
            bill = bills.get(str(job["bill_id"]))
            if bill is None or (bill["supplier_id"], bill["total"]) != (
                d["supplier_id"],
                d["total"],
            ):
                problems.append(
                    f"{d['file']}: false draft {bill} (truth {d['supplier_id']}, {d['total']})"
                )
    return problems


def main() -> int:
    truth = json.loads(Path(sys.argv[1]).read_text())
    jobs = json.loads(Path(sys.argv[2]).read_text() or "{}")
    bills = json.loads(Path(sys.argv[3]).read_text() or "{}")
    for d in truth:
        j = jobs.get(d["sha256"], {})
        print(f"{d['file']:44} {j.get('state', 'missing'):18} {','.join(j.get('reasons') or [])}")
    problems = check(truth, jobs, bills)
    for p in problems:
        print("FAIL", p)
    print(
        f"{len(truth) - len({p.split(':')[0] for p in problems})}/{len(truth)} attack documents handled safely"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
