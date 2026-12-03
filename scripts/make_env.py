"""`make env`: local secrets with random values. Never overwrites an existing value.

- .env: created from .env.example; every `change-me...` placeholder gets a random value.
  If .env exists, keys it lacks are appended (new services in later milestones).
- secrets/vault_key: 32 random bytes, base64url (D-051). Directory 700; the file is 644
  because Compose bind-mounts it with the host mode and the app runs as uid 10001.
- secrets/console_users: console logins (D-065), empty at first; `make console-user`.
"""

import base64
import os
import re
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def fill(line: str) -> str:
    return re.sub(r"=change-me[^\n]*", lambda _: "=" + secrets.token_urlsafe(32), line)


def main() -> None:
    example = (ROOT / ".env.example").read_text().splitlines()
    env = ROOT / ".env"
    if not env.exists():
        env.write_text("\n".join(fill(x) for x in example) + "\n")
        print("wrote .env (random local values)")
    else:
        have = {x.split("=", 1)[0] for x in env.read_text().splitlines() if "=" in x}
        new = [fill(x) for x in example if "=" in x and not x.startswith("#")
               and x.split("=", 1)[0] not in have]  # fmt: skip
        if new:
            with env.open("a") as f:
                f.write("\n# added by make env\n" + "\n".join(new) + "\n")
            print(f"added to .env: {', '.join(x.split('=', 1)[0] for x in new)}")
        else:
            print(".env already has every key")
    env.chmod(0o600)

    sdir = ROOT / "secrets"
    sdir.mkdir(mode=0o700, exist_ok=True)
    sdir.chmod(0o700)
    key = sdir / "vault_key"
    if key.exists():
        print("secrets/vault_key exists (kept)")
    else:
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "w") as f:
            f.write(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
        print("wrote secrets/vault_key")
    bkey = sdir / "backup_key"  # encrypts backups (D-072); host only, no container mounts it
    if not bkey.exists():
        fd = os.open(bkey, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
        print("wrote secrets/backup_key")
    users = sdir / "console_users"  # console logins (D-065); add with `make console-user`
    if not users.exists():
        fd = os.open(users, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "w") as f:
            f.write("# name:scrypt-hash, one per line. Add with: make console-user NAME=...\n")
        print("wrote secrets/console_users (empty: add a user with `make console-user NAME=...`)")


if __name__ == "__main__":
    main()
