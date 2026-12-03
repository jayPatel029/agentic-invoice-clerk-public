"""logs/alerts.log: one JSON object per line. Codes and IDs only, never log or document text."""

import json
import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALERTS = ROOT / "logs" / "alerts.log"
SAFE_ID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")


def safe_id(value: object) -> str:
    """A UUID, or '-'. Job ids in refused calls are chosen by the caller."""
    return value if isinstance(value, str) and SAFE_ID.fullmatch(value) else "-"


@dataclass(frozen=True)
class Alert:
    code: str
    detail: dict[str, str] = field(default_factory=dict)
    once: bool = False  # an event (written each time), not a lasting condition

    @property
    def key(self) -> str:
        """Changing numbers must not make a lasting problem look new."""
        stable = {k: v for k, v in self.detail.items() if k in ("service", "provider", "limit")}
        return json.dumps([self.code, stable], sort_keys=True)


class AlertLog:
    def __init__(
        self, path: Path = ALERTS, clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    ) -> None:
        self.path = path
        self.clock = clock
        self.state_file = path.with_name("watch_open.json")
        path.parent.mkdir(exist_ok=True)
        self.open: dict[str, str] = {}
        if self.state_file.exists():
            self.open = json.loads(self.state_file.read_text())

    def write(self, event: str, code: str, detail: dict[str, str]) -> None:
        line = {"time": self.clock().isoformat(timespec="seconds"), "event": event, "code": code}
        with self.path.open("a") as f:
            f.write(json.dumps({**line, **detail}) + "\n")

    def update(self, alerts: Iterable[Alert], unchecked: Collection[str] = ()) -> int:
        """Write new alerts and cleared conditions. Returns how many were raised.

        `unchecked`: codes whose check did not run; their open alerts stay open."""
        raised = 0
        current: dict[str, str] = {}
        for a in alerts:
            if a.once:
                self.write("raised", a.code, a.detail)
                raised += 1
                continue
            current[a.key] = a.code
            if a.key not in self.open:
                self.write("raised", a.code, a.detail)
                raised += 1
        for key, code in self.open.items():
            if key in current:
                continue
            if code in unchecked:
                current[key] = code
            else:
                self.write("cleared", code, json.loads(key)[1])
        self.open = current
        self.state_file.write_text(json.dumps(current))
        return raised
