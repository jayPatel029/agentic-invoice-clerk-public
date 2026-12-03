import os
import time
from pathlib import Path

from shared.heartbeat import beat, fresh


def test_fresh_only_after_a_recent_beat(tmp_path: Path) -> None:
    f = tmp_path / "hb"
    assert not fresh(10, f)
    beat(f)
    assert fresh(10, f)
    old = time.time() - 60
    os.utime(f, (old, old))
    assert not fresh(10, f)
