"""Console login (D-065): named users with scrypt hashes, server-side sessions, lockout.

Users file (`secrets/console_users`, Compose secret): one `name:hash` per line.
Write it with `make console-user NAME=...`; never by hand-copying a password.
"""

import base64
import hashlib
import hmac
import re
import secrets
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock

# scrypt cost: 2^15 x 8 x 128 bytes = 32 MiB of memory per check.
N, R, P, DKLEN = 2**15, 8, 1, 32
MAXMEM = 64 * 1024 * 1024
NAME = re.compile(r"[a-z][a-z0-9_.-]{1,31}")

IDLE_TIMEOUT = timedelta(minutes=30)
MAX_AGE = timedelta(hours=8)
MAX_FAILURES = 5
LOCKOUT = timedelta(minutes=5)

Clock = Callable[[], datetime]


def _now() -> datetime:
    return datetime.now(UTC)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, dklen=DKLEN, maxmem=MAXMEM)
    return f"scrypt${N}${R}${P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time compare. Only our own parameters are accepted (no downgrade)."""
    try:
        scheme, n, r, p, salt, want = stored.split("$")
        if scheme != "scrypt" or (int(n), int(r), int(p)) != (N, R, P):
            return False
        expected = _unb64(want)
        dk = hashlib.scrypt(
            password.encode(), salt=_unb64(salt), n=N, r=R, p=P, dklen=DKLEN, maxmem=MAXMEM
        )
    except (ValueError, TypeError):
        return False
    return len(expected) == DKLEN and hmac.compare_digest(dk, expected)


# Checked when the user name is unknown, so both cases take about the same time.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def load_users(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    users: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, stored = line.split(":", 1)
        if NAME.fullmatch(name) and stored.startswith("scrypt$"):
            users[name] = stored
    return users


@dataclass
class Session:
    user: str
    csrf: str
    created: datetime
    seen: datetime


class Sessions:
    """In memory: a console restart logs everyone out. Session IDs are 256-bit random."""

    def __init__(self, clock: Clock = _now) -> None:
        self._clock = clock
        self._by_id: dict[str, Session] = {}
        self._lock = Lock()

    def create(self, user: str) -> str:
        sid = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._by_id[sid] = Session(user, secrets.token_urlsafe(32), now, now)
        return sid

    def get(self, sid: str | None) -> Session | None:
        if not sid:
            return None
        now = self._clock()
        with self._lock:
            s = self._by_id.get(sid)
            if s is None:
                return None
            if now - s.seen > IDLE_TIMEOUT or now - s.created > MAX_AGE:
                del self._by_id[sid]
                return None
            s.seen = now
            return s

    def drop(self, sid: str | None) -> None:
        with self._lock:
            self._by_id.pop(sid or "", None)


class Throttle:
    """MAX_FAILURES failed logins for one name within LOCKOUT lock that name for LOCKOUT."""

    def __init__(self, clock: Clock = _now) -> None:
        self._clock = clock
        self._fails: dict[str, deque[datetime]] = defaultdict(deque)
        self._lock = Lock()

    def _trim(self, name: str) -> deque[datetime]:
        q = self._fails[name]
        while q and self._clock() - q[0] > LOCKOUT:
            q.popleft()
        return q

    def failed(self, name: str) -> None:
        with self._lock:
            self._trim(name).append(self._clock())

    def locked(self, name: str) -> bool:
        with self._lock:
            return len(self._trim(name)) >= MAX_FAILURES

    def reset(self, name: str) -> None:
        with self._lock:
            self._fails.pop(name, None)
