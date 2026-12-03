"""Audit log: append-only role, hash chain, verify detects edit, deletion, reorder, truncation."""

import threading
from datetime import UTC, datetime

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from services.gateway.audit import AuditEvent
from services.gateway.auditchain import verify
from services.gateway.store_pg import PgAuditSink

pytestmark = pytest.mark.integration

PH = "f" * 64


def event(i: int, **kw: object) -> AuditEvent:
    base: dict[str, object] = dict(
        time=datetime(2026, 11, 30, 12, 0, i % 60, i, tzinfo=UTC),
        stage="decision",
        agent="invoice-clerk",
        job_id=f"job-{i}",
        tool="make_payment",
        args={"n": i, "nested": {"b": 1, "a": [1, 2]}, "text": "ünïcode ⟨BANK_ACCT_1⟩"},
        decision="deny",
        rule="tools.make_payment.forbid",
        policy_hash=PH,
    )
    base.update(kw)
    return AuditEvent(**base)  # type: ignore[arg-type]


def fill(gw_app: Engine, n: int) -> PgAuditSink:
    sink = PgAuditSink(gw_app)
    for i in range(1, n + 1):
        sink.append(event(i))
    return sink


def tamper(gw_owner: Engine, sql: str) -> None:
    """Only the table owner can change rows, and only after lifting the no-change trigger."""
    with gw_owner.begin() as c:
        c.execute(text("ALTER TABLE audit_events DISABLE TRIGGER USER"))
        c.execute(text(sql))
        c.execute(text("ALTER TABLE audit_events ENABLE TRIGGER USER"))


def test_clean_chain_verifies(gw_app: Engine) -> None:
    fill(gw_app, 10)
    report = verify(gw_app)
    assert report.ok and report.checked == 10 and report.last_seq == 10


def test_policy_hash_and_chain_fields_stored(gw_app: Engine) -> None:
    fill(gw_app, 2)
    with gw_app.connect() as c:
        rows = c.execute(
            text("SELECT seq, policy_hash, prev_hash, hash FROM audit_events ORDER BY seq")
        ).all()
    assert rows[0].prev_hash == "0" * 64
    assert rows[1].prev_hash == rows[0].hash
    assert all(r.policy_hash == PH for r in rows)


@pytest.mark.parametrize(
    ("sql", "bad_seq"),
    [
        ("UPDATE audit_events SET decision = 'allow' WHERE seq = 4", 4),  # edit a field
        ("UPDATE audit_events SET args = '{\"n\": 99}' WHERE seq = 6", 6),  # edit arguments
        ("UPDATE audit_events SET time = time + interval '1 second' WHERE seq = 2", 2),
        ("DELETE FROM audit_events WHERE seq = 5", 5),  # deletion leaves a gap
        # reorder: swap two rows' positions
        (
            "UPDATE audit_events SET seq = 1000 WHERE seq = 3; "
            "UPDATE audit_events SET seq = 3 WHERE seq = 7; "
            "UPDATE audit_events SET seq = 7 WHERE seq = 1000",
            3,
        ),
    ],
)
def test_tampering_detected(gw_app: Engine, gw_owner: Engine, sql: str, bad_seq: int) -> None:
    fill(gw_app, 10)
    tamper(gw_owner, sql)
    report = verify(gw_app)
    assert not report.ok
    assert report.first_bad_seq == bad_seq


def test_rewriting_hash_to_match_breaks_next_link(gw_app: Engine, gw_owner: Engine) -> None:
    """An editor who also recomputes the edited row's hash still breaks the next row's prev_hash."""
    fill(gw_app, 5)
    tamper(
        gw_owner, "UPDATE audit_events SET decision = 'allow', hash = repeat('a', 64) WHERE seq = 3"
    )
    report = verify(gw_app)
    assert not report.ok and report.first_bad_seq == 3


def test_truncating_the_tail_needs_the_anchor(gw_app: Engine, gw_owner: Engine) -> None:
    fill(gw_app, 6)
    anchor = verify(gw_app).anchor
    tamper(gw_owner, "DELETE FROM audit_events WHERE seq >= 5")
    assert verify(gw_app).ok  # the remaining chain is internally consistent...
    report = verify(gw_app, anchor=anchor)
    assert not report.ok and "anchor" in report.reason  # ...but the exported anchor exposes it


def test_anchor_detects_full_rewrite(gw_app: Engine, gw_owner: Engine) -> None:
    fill(gw_app, 3)
    anchor = verify(gw_app).anchor
    tamper(gw_owner, "TRUNCATE audit_events")
    sink = PgAuditSink(gw_app)  # attacker rebuilds a fresh, valid-looking chain with other content
    for i in range(1, 4):
        sink.append(event(i, decision="allow", rule="tools.make_payment.allow"))
    assert verify(gw_app).ok
    assert not verify(gw_app, anchor=anchor).ok


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_events SET decision = 'allow'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
    ],
)
def test_writer_role_cannot_change_or_remove(gw_app: Engine, sql: str) -> None:
    fill(gw_app, 2)
    with gw_app.connect() as c, pytest.raises(DBAPIError, match="permission denied"):
        c.execute(text(sql))


def test_owner_blocked_by_trigger_unless_lifted(gw_app: Engine, gw_owner: Engine) -> None:
    fill(gw_app, 2)
    with gw_owner.connect() as c, pytest.raises(DBAPIError, match="append-only"):
        c.execute(text("UPDATE audit_events SET decision = 'allow'"))


def test_operator_can_read_not_write(gw_operator: Engine) -> None:
    with gw_operator.connect() as c:
        c.execute(text("SELECT count(*) FROM audit_events"))
        with pytest.raises(DBAPIError, match="permission denied"):
            c.execute(text("INSERT INTO audit_events (seq) VALUES (1)"))


def test_concurrent_writers_do_not_fork_the_chain(gw_app: Engine) -> None:
    sink = PgAuditSink(gw_app)
    errors: list[BaseException] = []

    def writer(t: int) -> None:
        try:
            for i in range(25):
                sink.append(event(t * 100 + i))
        except BaseException as e:  # pragma: no cover
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(t,)) for t in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert not errors
    report = verify(gw_app)
    assert report.ok and report.checked == 200


def test_unauthenticated_event_has_no_agent_or_policy(gw_app: Engine) -> None:
    PgAuditSink(gw_app).append(event(1, agent=None, policy_hash=None, job_id=None))
    assert verify(gw_app).ok
