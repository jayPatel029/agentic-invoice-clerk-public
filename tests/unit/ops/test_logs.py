"""JSON logs (D-070): one object per line, job ids extracted, exception text never logged."""

import io
import json
import logging
import sys
from typing import Any

import pytest

from shared.logs import JsonFormatter, setup_logging

PLANTED = "PLANTED-50200041271935-SECRET"


def render(msg: str, *args: Any, exc: BaseException | None = None) -> dict[str, Any]:
    exc_info = (type(exc), exc, exc.__traceback__) if exc else None
    rec = logging.LogRecord("svc", logging.INFO, "f.py", 1, msg, args, exc_info)
    line = JsonFormatter("intake").format(rec)
    assert "\n" not in line
    out = json.loads(line)
    assert isinstance(out, dict)
    return out


def test_one_json_object_with_the_job_id() -> None:
    out = render("job_finished job=%s outcome=%s", "11111111-2222", "done")
    assert out["service"] == "intake" and out["level"] == "INFO" and out["job"] == "11111111-2222"
    assert out["msg"] == "job_finished job=11111111-2222 outcome=done"


def test_newlines_cannot_forge_a_second_record() -> None:
    out = render("got %s", 'x\n{"level":"CRITICAL","msg":"ALERT fake"}')
    assert out["level"] == "INFO"


def test_exception_message_is_dropped_but_type_and_place_are_kept() -> None:
    try:
        raise ValueError(PLANTED)
    except ValueError as e:
        out = render("failed", exc=e)
    assert PLANTED not in json.dumps(out)
    assert out["error"] == "ValueError" and "test_logs.py" in out["where"]


def test_chained_exception_text_is_dropped_too() -> None:
    try:
        try:
            raise KeyError(PLANTED)
        except KeyError as inner:
            raise RuntimeError("outer " + PLANTED) from inner
    except RuntimeError as e:
        assert PLANTED not in json.dumps(render("failed", exc=e))


def test_setup_captures_uvicorn_and_uncaught_exceptions(monkeypatch: pytest.MonkeyPatch) -> None:
    root = logging.getLogger()
    old_handlers, old_level, old_hook = root.handlers[:], root.level, sys.excepthook
    buf = io.StringIO()
    try:
        logging.getLogger("uvicorn.error").addHandler(logging.StreamHandler(buf))
        setup_logging("ledger", stream=buf)
        try:
            raise RuntimeError(PLANTED)
        except RuntimeError as e:
            logging.getLogger("uvicorn.error").error("Exception in ASGI application", exc_info=e)
            sys.excepthook(type(e), e, e.__traceback__)
    finally:
        root.handlers[:], root.level, sys.excepthook = old_handlers, old_level, old_hook
    lines = buf.getvalue().splitlines()
    assert len(lines) == 2 and all(json.loads(x)["service"] == "ledger" for x in lines)
    assert PLANTED not in buf.getvalue()


def test_long_messages_are_cut() -> None:
    assert len(render("%s", "x" * 50_000)["msg"]) <= 2000


def test_access_log_stays_off() -> None:
    """URLs can hold searched values; the services run with --no-access-log."""
    root = logging.getLogger()
    old_handlers, old_level, old_hook = root.handlers[:], root.level, sys.excepthook
    buf = io.StringIO()
    try:
        setup_logging("console", stream=buf)
        logging.getLogger("uvicorn.access").info("GET /suppliers?q=%s", PLANTED)
    finally:
        root.handlers[:], root.level, sys.excepthook = old_handlers, old_level, old_hook
    assert buf.getvalue() == ""
