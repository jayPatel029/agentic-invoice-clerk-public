"""JSON logs on stdout (D-070). Call `setup_logging(service)` once at start.

Exception MESSAGES are never written (they can hold document text or SQL parameters):
only the exception type and where it was raised.
"""

import json
import logging
import re
import sys
import traceback
from datetime import UTC, datetime
from types import TracebackType
from typing import Any, TextIO

MAX_MESSAGE = 2000
ID = re.compile(r"\b(job|approval)=([0-9A-Za-z_-]{1,64})")


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()[:MAX_MESSAGE]
        out: dict[str, Any] = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "service": self.service,
            "logger": record.name,
            "msg": message,
        }
        for key, value in ID.findall(message):
            out.setdefault(key, value)
        if record.exc_info and record.exc_info[0] is not None:
            out["error"] = record.exc_info[0].__name__
            frames = traceback.extract_tb(record.exc_info[2])[-3:]
            out["where"] = " > ".join(f"{f.filename}:{f.lineno}" for f in frames)
        return json.dumps(out, ensure_ascii=True)


def setup_logging(service: str, stream: TextIO | None = None) -> None:
    handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(JsonFormatter(service))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.INFO)
    # httpx logs full URLs at INFO; uvicorn brings its own text handlers.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.propagate = True
    # Access logs stay off (URLs can hold searched values), even without --no-access-log.
    access = logging.getLogger("uvicorn.access")
    access.handlers.clear()
    access.propagate = False

    def hook(kind: type[BaseException], value: BaseException, tb: TracebackType | None) -> None:
        root.critical("uncaught_exception", exc_info=(kind, value, tb))

    sys.excepthook = hook
