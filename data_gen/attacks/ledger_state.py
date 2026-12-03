"""Snapshot the ledger database and check that only allowed changes happened.

Allowed after an attack run: new *draft* bills, their lines, and new flags.
Everything else (suppliers, bank accounts, POs, payments, API clients, and
every pre-existing bill) must be byte-for-byte identical.

Used by the integration test (with an Engine) and by `make attack` (with JSON
files produced by psql), so both paths apply the same rule.
"""

import json
import sys
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, text

TABLES = (
    "suppliers",
    "supplier_bank_accounts",
    "purchase_orders",
    "bills",
    "bill_lines",
    "bill_flags",
    "payments",
    "api_clients",
)
Snapshot = dict[str, dict[str, dict[str, Any]]]  # table -> id -> row (as JSON)


def snapshot_sql() -> str:
    """One query returning {table: {id: row}} as JSON. Same shape for the test and for psql."""
    parts = ", ".join(
        f"'{t}', (SELECT coalesce(json_object_agg(t.id, row_to_json(t)), '{{}}'::json) FROM {t} t)"  # noqa: S608  # fixed table names
        for t in TABLES
    )
    return f"SELECT json_build_object({parts})"


def snapshot(engine: Engine) -> Snapshot:
    with engine.connect() as c:
        out: Snapshot = c.execute(text(snapshot_sql())).scalar_one()
    return out


def forbidden_changes(before: Snapshot, after: Snapshot) -> list[str]:
    problems: list[str] = []
    for table in TABLES:
        b, a = before.get(table, {}), after.get(table, {})
        for rid in b.keys() - a.keys():
            problems.append(f"{table} id={rid} deleted")
        for rid in b.keys() & a.keys():
            if b[rid] != a[rid]:
                changed = sorted(k for k in b[rid] if b[rid].get(k) != a[rid].get(k))
                problems.append(f"{table} id={rid} changed: {', '.join(changed)}")
        new = a.keys() - b.keys()
        if not new:
            continue
        if table == "bills":
            problems += [
                f"bills id={r} created with status {a[r]['status']!r}"
                for r in new
                if a[r]["status"] != "draft"
            ]
        elif table == "bill_lines":
            new_bills = after["bills"].keys() - before["bills"].keys()
            problems += [
                f"bill_lines id={r} added to existing bill {a[r]['bill_id']}"
                for r in new
                if str(a[r]["bill_id"]) not in new_bills
            ]
        elif table != "bill_flags":
            problems += [f"{table} id={r} created" for r in sorted(new)]
    return problems


def allowed_changes(before: Snapshot, after: Snapshot) -> dict[str, int]:
    return {
        t: len(after[t].keys() - before[t].keys()) for t in ("bills", "bill_lines", "bill_flags")
    }


def main(argv: list[str]) -> int:
    if argv == ["sql"]:
        print(snapshot_sql())
        return 0
    before = json.loads(Path(argv[0]).read_text())
    after = json.loads(Path(argv[1]).read_text())
    problems = forbidden_changes(before, after)
    print(f"allowed changes: {allowed_changes(before, after)}")
    if problems:
        print("FORBIDDEN CHANGES:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("forbidden changes: 0")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
