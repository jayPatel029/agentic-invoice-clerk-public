"""`make console-user NAME=asha`: add or replace a console user (D-065).

Asks for the password twice (never on the command line, so it stays out of shell
history) and writes `name:scrypt-hash` to secrets/console_users. Restart the console
to load it: `docker compose restart console`.
"""

import getpass
import os
import sys
from pathlib import Path

from services.console.auth import NAME, hash_password

MIN_LENGTH = 12


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not NAME.fullmatch(argv[1]):
        print("usage: python -m services.console.adduser NAME  (a-z, 0-9, . _ -; 2-32 chars)")
        return 2
    name = argv[1]
    pw = getpass.getpass(f"New password for {name}: ")
    if len(pw) < MIN_LENGTH:
        print(f"password must be at least {MIN_LENGTH} characters")
        return 1
    if getpass.getpass("Repeat: ") != pw:
        print("passwords differ")
        return 1
    path = Path(os.environ.get("CONSOLE_USERS_FILE", "secrets/console_users"))
    lines = (
        [x for x in path.read_text().splitlines() if not x.startswith(f"{name}:")]
        if path.exists()
        else []
    )
    lines.append(f"{name}:{hash_password(pw)}")
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o644)  # bind-mounted with host mode; the app runs as uid 10001 (like vault_key)
    print(f"saved user {name} to {path}. Restart the console: docker compose restart console")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
