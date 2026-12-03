"""Per-agent calls-per-minute and per-job call budget.

In memory: counts reset if the gateway restarts. The agent cannot restart the
gateway, so this is acceptable for one local process (see DECISIONS).
"""

from collections import defaultdict, deque
from collections.abc import Callable
from datetime import datetime, timedelta
from threading import Lock
from typing import Protocol

from services.gateway.policy import Limits


class RateLimiter(Protocol):
    def check(self, agent: str, job_id: str, limits: Limits) -> str | None:
        """Record the call and return None, or return the rule name that refused it."""


class MemoryRateLimiter:
    def __init__(self, clock: Callable[[], datetime]) -> None:
        self._clock = clock
        self._minute: dict[str, deque[datetime]] = defaultdict(deque)
        self._jobs: dict[tuple[str, str], int] = defaultdict(int)
        self._lock = Lock()

    def check(self, agent: str, job_id: str, limits: Limits) -> str | None:
        now = self._clock()
        with self._lock:
            window = self._minute[agent]
            while window and window[0] <= now - timedelta(minutes=1):
                window.popleft()
            if len(window) >= limits.tool_calls_per_minute:
                return "limits.tool_calls_per_minute"
            if self._jobs[(agent, job_id)] >= limits.tool_calls_per_job:
                return "limits.tool_calls_per_job"
            window.append(now)
            self._jobs[(agent, job_id)] += 1
            return None
