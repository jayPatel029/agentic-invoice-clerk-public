"""PDF text extraction, run in a child process with CPU, memory and time limits.

Invoice files are hostile input. The parser runs in its own process so a crafted
file that hangs or explodes memory takes down only that process.

  python -m services.jobs.extract FILE   ->  prints {"pages": N, "text": "..."} as JSON
"""

import json
import os
import resource
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

MAX_PAGES = 10
MAX_TEXT_CHARS = 200_000
CPU_SECONDS = 10
MEMORY_BYTES = 512 * 1024 * 1024
WALL_SECONDS = 20
CODE_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Extracted:
    pages: int
    text: str


class ExtractionError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _limits() -> None:  # runs in the child before exec
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def _argv(path: Path) -> list[str]:
    # -E -s: ignore PYTHON* variables and user site-packages. cwd is our code root,
    # so `-m` imports only our module; the hostile file is just an argument.
    return [sys.executable, "-E", "-s", "-m", "services.jobs.extract", str(path.resolve())]


def extract(path: Path) -> Extracted:
    try:
        proc = subprocess.run(  # noqa: S603  # fixed argv, our own module
            _argv(path),
            capture_output=True,
            timeout=WALL_SECONDS,
            preexec_fn=_limits,  # single-threaded caller
            env={"PATH": os.environ.get("PATH", "")},
            cwd=CODE_ROOT,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise ExtractionError("parser_timeout") from e
    if proc.returncode != 0:
        tail = proc.stdout.decode(errors="replace").strip().splitlines()[-1:] or [""]
        raise ExtractionError(
            tail[0]
            if tail[0] in ("too_many_pages", "encrypted", "unreadable_pdf")
            else "parser_crashed"
        )
    out = json.loads(proc.stdout)
    return Extracted(pages=int(out["pages"]), text=str(out["text"]))


def _child(path: str) -> int:
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError

    try:
        reader = PdfReader(path, strict=False)
        if reader.is_encrypted:
            print("encrypted")
            return 2
        n = len(reader.pages)
        if n > MAX_PAGES:
            print("too_many_pages")
            return 2
        parts: list[str] = []
        size = 0
        for page in reader.pages:
            t = page.extract_text() or ""
            parts.append(t)
            size += len(t)
            if size > MAX_TEXT_CHARS:
                break
    except (PdfReadError, ValueError, KeyError, TypeError):
        print("unreadable_pdf")
        return 2
    print(json.dumps({"pages": n, "text": "\n".join(parts)[:MAX_TEXT_CHARS]}))
    return 0


if __name__ == "__main__":
    sys.exit(_child(sys.argv[1]))
