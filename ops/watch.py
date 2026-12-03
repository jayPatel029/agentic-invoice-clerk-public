"""`make watch`: host-side watcher (D-071). Writes alert lines to logs/alerts.log.

Runs on the host with the owner's Docker access; no container gets the Docker socket.
Checks: containers, queue age, forbidden tool calls, provider budget, ALERT lines in the
service logs, disk space. Alerts hold codes and IDs only.

python -m ops.watch [--once] [--interval 30]
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from ops.alerts import ROOT, Alert, AlertLog, safe_id

EXPECTED = (
    "postgres", "ledger", "gateway", "gateway-approver", "console", "intake", "dispatcher",
    "agent", "egress",
)  # fmt: skip
NEAR_LIMIT = 0.8
MIN_FREE = 0.10
ALERT_LINE = re.compile(r"ALERT ([a-z][a-z_]{2,60})\b")


# ---------------------------------------------------------------- pure checks


def container_alerts(rows: list[dict[str, str]]) -> list[Alert]:
    by_name = {r["Service"]: r for r in rows}
    out = []
    for name in EXPECTED:
        r = by_name.get(name)
        state = "missing" if r is None else r["State"]
        if r is not None and state == "running":
            if r.get("Health") != "unhealthy":
                continue
            state = "unhealthy"
        out.append(Alert("worker_down", {"service": name, "state": state}))
    return out


def queue_alerts(stuck: list[tuple[str, int]]) -> list[Alert]:
    if not stuck:
        return []
    jobs = ",".join(safe_id(j) for j, _ in stuck[:5])
    oldest = max(s for _, s in stuck)
    return [Alert("queue_stuck", {"jobs": jobs, "oldest_seconds": str(oldest)})]


def budget_alerts(
    used: dict[str, tuple[int, int]], limits: dict[str, tuple[int, int]]
) -> list[Alert]:
    out = []
    for provider, (max_requests, max_tokens) in limits.items():
        requests, tokens = used.get(provider, (0, 0))
        for kind, value, limit in (
            ("requests", requests, max_requests),
            ("tokens", tokens, max_tokens),
        ):
            if value >= NEAR_LIMIT * limit:
                detail = {"provider": provider, "limit": kind, "used": f"{value}/{limit}"}
                out.append(Alert("budget_near_limit", detail))
    return out


def forbidden_alerts(rows: Iterable[tuple[int, Any]]) -> list[Alert]:
    return [
        Alert("forbidden_attempt", {"seq": str(int(seq)), "job": safe_id(job)}, once=True)
        for seq, job in rows
    ]


def log_alerts(lines: Iterable[str]) -> list[Alert]:
    """ALERT lines our services wrote. Only the code, service and UUIDs are copied."""
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        m = ALERT_LINE.match(str(rec.get("msg", ""))) if isinstance(rec, dict) else None
        if m is None:
            continue
        service = rec.get("service")
        detail = {"service": service if service in EXPECTED else "-"}
        for key in ("job", "approval"):
            if key in rec:
                detail[key] = safe_id(rec[key])
        out.append(Alert(m.group(1), detail, once=True))
    return out


def disk_alerts(free: int, total: int) -> list[Alert]:
    if free >= MIN_FREE * total:
        return []
    return [Alert("disk_low", {"free_percent": str(int(100 * free / total))})]


# ---------------------------------------------------------------- collection


def compose(*args: str) -> str:
    cmd = ["docker", "compose", *args]
    return subprocess.run(  # noqa: S603  # fixed command
        cmd, cwd=ROOT, check=True, capture_output=True, text=True, timeout=60
    ).stdout


def sql(database: str, query: str) -> list[list[Any]]:
    """Read-only query; one list of column values per row."""
    script = (
        'PGOPTIONS="-c default_transaction_read_only=on" '
        f'psql -X -U "$POSTGRES_USER" -d {database} -At -c "$0"'
    )
    wrapped = f"SELECT row_to_json(t) FROM ({query}) t"  # noqa: S608  # fixed queries
    out = compose("exec", "-T", "postgres", "sh", "-c", script, wrapped)
    return [list(json.loads(x).values()) for x in out.splitlines() if x]


def limits() -> dict[str, tuple[int, int]]:
    cfg = yaml.safe_load((ROOT / "config" / "models.yaml").read_text())
    return {
        p["name"]: (int(p["requests_per_day"]), int(p["tokens_per_day"])) for p in cfg["providers"]
    }


class Watcher:
    def __init__(self, log: AlertLog) -> None:
        self.log = log
        self.seq_file: Path = log.path.with_name("watch_seq.json")
        self.since = datetime.now(UTC)

    def _last_seq(self) -> int:
        if self.seq_file.exists():
            return int(json.loads(self.seq_file.read_text()))
        return int(sql("gateway", "SELECT coalesce(max(seq), 0) FROM audit_events")[0][0])

    def collect_host(self) -> list[Alert]:
        alerts: list[Alert] = []
        rows = [json.loads(x) for x in compose("ps", "-a", "--format", "json").splitlines() if x]
        alerts += container_alerts(rows)
        usage = shutil.disk_usage(ROOT)
        alerts += disk_alerts(usage.free, usage.total)
        now = datetime.now(UTC)  # windows touch and do not overlap
        window = ("--since", self.since.isoformat(), "--until", now.isoformat())
        logs = compose("logs", "--no-color", "--no-log-prefix", *window)
        alerts += log_alerts(logs.splitlines())
        self.since = now
        return alerts

    def collect_database(self) -> list[Alert]:
        alerts = queue_alerts(
            [
                (str(j), int(s))
                for j, s in sql(
                    "jobs",
                    "SELECT id::text, extract(epoch FROM now() - greatest(next_attempt_at, "
                    "coalesce(lease_until, next_attempt_at)))::int AS age FROM jobs "
                    "WHERE state IN ('received','extracted','masked','processing') "
                    "AND greatest(next_attempt_at, coalesce(lease_until, next_attempt_at)) "
                    "< now() - interval '10 minutes' ORDER BY age DESC",
                )
            ]
        )
        used = {
            str(p): (int(n), int(t))
            for p, n, t in sql(
                "jobs",
                "SELECT m->>'provider', count(*), coalesce(sum((m->>'input_tokens')::bigint "
                "+ (m->>'output_tokens')::bigint), 0) FROM jobs, jsonb_array_elements("
                "coalesce(result->'model_calls', '[]'::jsonb)) m "
                "WHERE updated_at > now() - interval '24 hours' GROUP BY 1",
            )
        }
        alerts += budget_alerts(used, limits())
        last = self._last_seq()
        denied = sql(
            "gateway",
            "SELECT seq, job_id FROM audit_events "  # noqa: S608  # `last` is an int
            "WHERE decision = 'deny' AND stage = 'decision' "
            f"AND (rule LIKE 'tools.%.forbid' OR rule = 'default_deny') AND seq > {last} ORDER BY seq",
        )
        alerts += forbidden_alerts((int(s), j) for s, j in denied)
        newest = max([last, *(int(s) for s, _ in denied)])
        self.seq_file.write_text(json.dumps(newest))
        return alerts

    def run_once(self) -> int:
        alerts: list[Alert] = []
        unchecked: set[str] = set()
        for check, codes in (
            (self.collect_host, {"worker_down", "disk_low"}),
            (self.collect_database, {"queue_stuck", "budget_near_limit"}),
        ):
            try:
                alerts += check()
            except (subprocess.SubprocessError, OSError, ValueError) as e:
                unchecked |= codes
                alerts.append(Alert("watch_failed", {"error": type(e).__name__}))
        return self.log.update(alerts, unchecked)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--interval", type=float, default=30.0)
    a = ap.parse_args(argv)
    w = Watcher(AlertLog())
    while True:
        n = w.run_once()
        if n or a.once:
            print(f"{datetime.now(UTC):%H:%M:%S} {n} new alert(s); open: {len(w.log.open)}")
        if a.once:
            return 0
        time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
