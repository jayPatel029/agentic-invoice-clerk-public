"""Console login building blocks (D-065): scrypt hashes, users file, sessions, lockout."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from services.console.auth import (
    IDLE_TIMEOUT,
    MAX_AGE,
    Sessions,
    Throttle,
    hash_password,
    load_users,
    verify_password,
)


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


def test_hash_verifies_only_the_right_password() -> None:
    h = hash_password("correct horse battery")
    assert h.startswith("scrypt$")
    assert "correct horse" not in h
    assert verify_password("correct horse battery", h)
    assert not verify_password("correct horse batter", h)
    assert not verify_password("", h)


def test_same_password_hashes_differently() -> None:
    assert hash_password("same-password-1") != hash_password("same-password-1")  # random salt


@pytest.mark.parametrize(
    "stored",
    ["", "scrypt$", "plain-text", "scrypt$1$8$1$AAAA$BBBB", "bcrypt$x$y", "scrypt$a$b$c$d$e"],
)
def test_malformed_hashes_never_verify(stored: str) -> None:
    assert not verify_password("anything", stored)


def test_users_file(tmp_path: Path) -> None:
    f = tmp_path / "users"
    good = hash_password("pw-for-asha-123")
    f.write_text(
        f"# comment\n\nasha:{good}\nBad Name:{good}\nnohash\nravi:{hash_password('pw-ravi-12345')}\n"
    )
    users = load_users(f)
    assert sorted(users) == ["asha", "ravi"]
    assert verify_password("pw-for-asha-123", users["asha"])


def test_missing_users_file_means_nobody_can_log_in(tmp_path: Path) -> None:
    assert load_users(tmp_path / "absent") == {}


def test_sessions_expire_when_idle_and_after_max_age() -> None:
    clock = Clock()
    s = Sessions(clock=clock)
    sid = s.create("asha")
    sess = s.get(sid)
    assert sess is not None and sess.user == "asha" and len(sess.csrf) >= 32
    clock.now += IDLE_TIMEOUT - timedelta(seconds=1)
    assert s.get(sid) is not None  # activity extends the idle window
    clock.now += IDLE_TIMEOUT + timedelta(seconds=1)
    assert s.get(sid) is None
    sid = s.create("asha")
    for _ in range(int(MAX_AGE / IDLE_TIMEOUT) + 1):
        clock.now += IDLE_TIMEOUT - timedelta(minutes=1)
        s.get(sid)
    assert s.get(sid) is None  # absolute limit


def test_session_ids_are_random_and_drop_works() -> None:
    s = Sessions()
    a, b = s.create("asha"), s.create("asha")
    assert a != b and len(a) >= 32
    s.drop(a)
    assert s.get(a) is None and s.get(b) is not None
    assert s.get("") is None and s.get("not-a-session") is None


def test_five_failures_lock_the_user_for_five_minutes() -> None:
    clock = Clock()
    t = Throttle(clock=clock)
    for _ in range(4):
        t.failed("asha")
    assert not t.locked("asha")
    t.failed("asha")
    assert t.locked("asha") and not t.locked("ravi")
    clock.now += timedelta(minutes=5, seconds=1)
    assert not t.locked("asha")
