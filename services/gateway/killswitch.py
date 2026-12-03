"""Kill switch interface. The Postgres version (store_pg.PgKillSwitch) is used at runtime."""

from typing import Protocol


class KillSwitch(Protocol):
    def is_on(self) -> bool: ...
    def engage(self, reason: str) -> None: ...


class MemoryKillSwitch:
    def __init__(self) -> None:
        self._on = False
        self.reason: str | None = None

    def is_on(self) -> bool:
        return self._on

    def engage(self, reason: str) -> None:
        self.set(True, reason)

    def set(self, on: bool, reason: str) -> None:
        self._on = on
        self.reason = reason
