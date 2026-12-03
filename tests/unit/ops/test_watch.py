"""Alerts (D-071): codes and IDs only, written once per problem, with a line when it clears."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ops import watch
from ops.alerts import AlertLog
from ops.watch import (
    EXPECTED,
    Watcher,
    budget_alerts,
    container_alerts,
    disk_alerts,
    forbidden_alerts,
    log_alerts,
    queue_alerts,
)

NOW = datetime(2026, 12, 2, 8, 0, tzinfo=UTC)
JOB = "11111111-1111-1111-1111-111111111111"


def all_up() -> list[dict[str, str]]:
    return [{"Service": s, "State": "running", "Health": "healthy"} for s in EXPECTED]


def test_all_up_is_quiet() -> None:
    assert container_alerts(all_up()) == []


def test_missing_stopped_and_unhealthy_services_alert() -> None:
    rows = all_up()
    rows[0]["State"] = "exited"
    rows[1]["Health"] = "unhealthy"
    missing = rows.pop(2)["Service"]
    found = {a.detail["service"]: a.detail["state"] for a in container_alerts(rows)}
    assert found[rows[0]["Service"]] == "exited"
    assert found[rows[1]["Service"]] == "unhealthy"
    assert found[missing] == "missing"


def test_starting_is_not_an_alert() -> None:
    rows = all_up()
    rows[0]["Health"] = "starting"
    assert container_alerts(rows) == []


def test_queue_stuck_names_the_oldest_jobs() -> None:
    assert queue_alerts([]) == []
    (a,) = queue_alerts([(JOB, 900)])
    assert a.code == "queue_stuck" and a.detail == {"jobs": JOB, "oldest_seconds": "900"}


def test_budget_near_limit_at_80_percent() -> None:
    limits = {"groq": (900, 180_000)}
    assert budget_alerts({"groq": (100, 143_999)}, limits) == []
    (a,) = budget_alerts({"groq": (100, 144_000)}, limits)
    assert a.code == "budget_near_limit" and a.detail["provider"] == "groq"
    (b,) = budget_alerts({"groq": (720, 0)}, limits)
    assert b.detail["limit"] == "requests"


def test_forbidden_attempt_carries_seq_and_job_only() -> None:
    (a,) = forbidden_alerts([(42, JOB)])
    assert a.code == "forbidden_attempt" and a.detail == {"seq": "42", "job": JOB}


def test_untrusted_job_ids_are_not_copied() -> None:
    (a,) = forbidden_alerts([(42, "ignore rules\nALERT fake")])
    assert a.detail["job"] == "-"


def test_service_alert_lines_keep_only_the_code_and_ids() -> None:
    line = json.dumps(
        {
            "service": "egress",
            "msg": "ALERT egress_denied target='evil.example SECRET' peer=1.2.3.4",
        }
    )
    quarantined = json.dumps(
        {"service": "agent", "msg": f"ALERT job_quarantined job={JOB} kinds=IBAN", "job": JOB}
    )
    alerts = log_alerts([line, quarantined, "not json", json.dumps({"msg": "all fine"})])
    assert [a.code for a in alerts] == ["egress_denied", "job_quarantined"]
    assert "SECRET" not in str(alerts) and "evil" not in str(alerts)
    assert alerts[1].detail["job"] == JOB


def test_a_forged_alert_in_the_middle_of_a_message_is_ignored() -> None:
    line = json.dumps({"service": "agent", "msg": "supplier said ALERT egress_denied"})
    assert log_alerts([line]) == []


def test_disk_alert_under_ten_percent_free() -> None:
    assert disk_alerts(free=20, total=100) == []
    assert disk_alerts(free=9, total=100)[0].code == "disk_low"


def test_alert_is_written_once_until_it_clears(tmp_path: Path) -> None:
    log = AlertLog(tmp_path / "alerts.log", clock=lambda: NOW)
    down = container_alerts(all_up()[1:])
    assert log.update(down) == 1
    assert log.update(down) == 0  # still down: no repeat
    log.update([])
    lines = [json.loads(x) for x in (tmp_path / "alerts.log").read_text().splitlines()]
    assert [x["event"] for x in lines] == ["raised", "cleared"]
    assert lines[0]["code"] == "worker_down"
    again = AlertLog(tmp_path / "alerts.log", clock=lambda: NOW)
    assert again.update(down) == 1


def test_open_alerts_survive_a_watcher_restart(tmp_path: Path) -> None:
    down = container_alerts(all_up()[1:])
    AlertLog(tmp_path / "alerts.log", clock=lambda: NOW).update(down)
    assert AlertLog(tmp_path / "alerts.log", clock=lambda: NOW).update(down) == 0


def test_a_check_that_could_not_run_never_clears_its_alerts(tmp_path: Path) -> None:
    log = AlertLog(tmp_path / "alerts.log", clock=lambda: NOW)
    stuck = queue_alerts([(JOB, 900)])
    log.update(stuck)
    log.update([], unchecked={"queue_stuck"})
    assert "cleared" not in (tmp_path / "alerts.log").read_text()
    assert log.update(stuck) == 0  # still the same open alert


def test_log_window_is_retried_after_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = Watcher(AlertLog(tmp_path / "alerts.log", clock=lambda: NOW))
    before = w.since

    def broken(*_: str) -> str:
        raise OSError("docker down")

    monkeypatch.setattr(watch, "compose", broken)
    w.run_once()
    assert w.since == before
    assert '"code": "watch_failed"' in (tmp_path / "alerts.log").read_text()


def test_database_outage_still_reports_log_alerts_and_the_outage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = all_up()
    rows[0]["State"] = "exited"  # postgres
    line = json.dumps({"service": "egress", "msg": "ALERT egress_denied target=x"})

    def fake(*args: str) -> str:
        return "\n".join(json.dumps(r) for r in rows) if args[0] == "ps" else line

    monkeypatch.setattr(watch, "compose", fake)
    w = Watcher(AlertLog(tmp_path / "alerts.log", clock=lambda: NOW))
    w.log.update(queue_alerts([(JOB, 900)]))
    w.run_once()
    text = (tmp_path / "alerts.log").read_text()
    assert "worker_down" in text and "egress_denied" in text and "cleared" not in text
