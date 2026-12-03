"""`make backup`: one encrypted file with every database and the original invoices (D-072).

Inside: pg_dump (custom format) of the four databases, roles without passwords, the inbox
volume, and a manifest (checksums, row counts, audit anchor). Encrypted with AES-256-GCM
under secrets/backup_key. Neither that key nor the vault key is inside.

python -m ops.backup run | keys DEST
"""

import base64
import binascii
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ops.alerts import ALERTS, ROOT, Alert, AlertLog

DATABASES = ("ledger", "gateway", "jobs", "vault")
SECRETS = ROOT / "secrets"
MAGIC = b"ICBACKUP1"
NONCE = 12
COUNTED = {
    "ledger": ("suppliers", "bills"),
    "gateway": ("audit_events", "approvals"),
    "jobs": ("jobs", "job_events"),
    "vault": ("vault_entries",),
}


class BackupError(Exception):
    pass


# ---------------------------------------------------------------- format


def seal(plain: bytes, key: bytes) -> bytes:
    nonce = os.urandom(NONCE)
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, plain, MAGIC)


def unseal(blob: bytes, key: bytes) -> bytes:
    head = len(MAGIC) + NONCE
    if len(blob) < head + 16 or not blob.startswith(MAGIC):
        raise BackupError("not a backup file")
    try:
        return AESGCM(key).decrypt(blob[len(MAGIC) : head], blob[head:], MAGIC)
    except InvalidTag:
        raise BackupError("backup failed authentication (wrong key or changed file)") from None


def pack(files: dict[str, bytes], facts: dict[str, Any]) -> bytes:
    manifest = {**facts, "sha256": {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in {**files, "manifest.json": json.dumps(manifest).encode()}.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def unpack(plain: bytes) -> tuple[dict[str, bytes], dict[str, Any]]:
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tar:
        for member in tar.getmembers():
            f = tar.extractfile(member)
            if f is not None:
                files[member.name] = f.read()
    manifest: dict[str, Any] = json.loads(files.pop("manifest.json"))
    for name, want in manifest["sha256"].items():
        if hashlib.sha256(files.get(name, b"")).hexdigest() != want:
            raise BackupError(f"checksum mismatch: {name}")
    return files, manifest


# ---------------------------------------------------------------- keys


def load_backup_key() -> bytes:
    try:
        key = base64.urlsafe_b64decode((SECRETS / "backup_key").read_text().strip())
    except (OSError, binascii.Error, ValueError):
        raise BackupError("secrets/backup_key missing or malformed: run `make env`") from None
    if len(key) != 32:
        raise BackupError("backup key must be 32 bytes")
    return key


def copy_keys(dest: Path) -> None:
    dest = dest.expanduser().resolve()
    if dest == ROOT or ROOT in dest.parents:
        raise BackupError("choose a folder outside the project")
    names = ("vault_key", "backup_key")
    for n in names:
        if (dest / n).exists():
            raise BackupError(f"{dest / n} exists; not overwritten")
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    for n in names:
        fd = os.open(dest / n, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write((SECRETS / n).read_bytes())


# ---------------------------------------------------------------- collection


def compose(*args: str) -> bytes:
    cmd = ["docker", "compose", *args]
    return subprocess.run(  # noqa: S603  # fixed command
        cmd, cwd=ROOT, check=True, capture_output=True, timeout=600
    ).stdout


def pg(command: str) -> bytes:
    """Run a fixed command in the postgres container, as the superuser over the local socket."""
    return compose("exec", "-T", "postgres", "sh", "-c", command)


def collect() -> dict[str, bytes]:
    files = {f"{db}.dump": pg(f'pg_dump -U "$POSTGRES_USER" -Fc {db}') for db in DATABASES}
    files["roles.sql"] = pg('pg_dumpall -U "$POSTGRES_USER" --roles-only --no-role-passwords')
    files["inbox.tar"] = compose(
        "exec", "-T", "intake", "python", "-c",
        "import sys,tarfile; t=tarfile.open(fileobj=sys.stdout.buffer,mode='w|'); "
        "t.add('/inbox',arcname='inbox'); t.close()",
    )  # fmt: skip
    if any(not data for data in files.values()):
        raise BackupError("an empty dump")
    return files


def facts() -> dict[str, Any]:
    counts: dict[str, int] = {}
    for db, tables in COUNTED.items():
        for t in tables:
            q = f"SELECT count(*) FROM {t}"  # noqa: S608  # fixed table names
            counts[f"{db}.{t}"] = int(pg(f'psql -X -U "$POSTGRES_USER" -d {db} -Atc "{q}"'))
    anchor = pg(
        'psql -X -U "$POSTGRES_USER" -d gateway -Atc '
        "\"SELECT seq || ':' || hash FROM audit_events ORDER BY seq DESC LIMIT 1\""
    )
    return {
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
        "counts_before": counts,
        "audit_anchor": anchor.decode().strip(),
    }


def run(out_dir: Path, alerts: Path = ALERTS) -> int:
    out_dir.mkdir(exist_ok=True, mode=0o700)
    tmp: Path | None = None
    try:
        key = load_backup_key()
        known = facts()  # before the dumps: each dump holds at least this much
        blob = seal(pack(collect(), known), key)
        unpack(unseal(blob, key))  # verify before keeping it
        name = f"invoice-clerk-{datetime.now(UTC):%Y%m%dT%H%M%SZ}.enc"
        tmp = out_dir / (name + ".part")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, out_dir / name)
    except Exception as e:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
        alert = Alert("backup_failed", {"error": type(e).__name__}, once=True)
        AlertLog(alerts).write("raised", alert.code, alert.detail)
        print(f"backup FAILED: {type(e).__name__} (alert written)")
        return 1
    print(f"wrote {out_dir / name} ({len(blob)} bytes, verified)")
    return 0


def main(argv: list[str]) -> int:
    if argv[1:] == ["run"]:
        return run(ROOT / "backups")
    if len(argv) == 3 and argv[1] == "keys":
        try:
            copy_keys(Path(argv[2]))
        except BackupError as e:
            print(e)
            return 1
        print("copied vault_key and backup_key. Keep this folder away from the backups.")
        return 0
    print("usage: python -m ops.backup run | keys DEST")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
