"""Liveness for loops that listen on no port: touch a file each round.

Compose health check: `python -m shared.heartbeat MAX_AGE_SECONDS`.
"""

import sys
import time
from pathlib import Path

FILE = Path("/tmp/heartbeat")  # noqa: S108  # container tmpfs, one process


def beat(path: Path = FILE) -> None:
    path.touch()


def fresh(max_age: float, path: Path = FILE) -> bool:
    try:
        return time.time() - path.stat().st_mtime <= max_age
    except OSError:
        return False


if __name__ == "__main__":
    sys.exit(0 if fresh(float(sys.argv[1])) else 1)
