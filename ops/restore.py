"""Restore a backup (D-073).

python -m ops.restore test FILE   into a throwaway Postgres container, then verify it
python -m ops.restore live FILE   into the running stack's EMPTY Postgres (refuses otherwise)

`live` needs the stack stopped except postgres and intake's volume; see docs/OVERVIEW.md, "Running it".
"""

import argparse
import secrets
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy import URL, Engine, create_engine, text

from ops.alerts import ROOT
from ops.backup import (
    COUNTED,
    DATABASES,
    SECRETS,
    BackupError,
    compose,
    load_backup_key,
    unpack,
    unseal,
)
from services.gateway.auditchain import Anchor, verify
from services.masker.vault import VaultCipher, load_key

Run = Callable[[str, bytes], bytes]  # (shell command in the postgres container, stdin) -> stdout


def postgres_image() -> str:
    import yaml

    image = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]["postgres"]["image"]
    return str(image)


def docker(*args: str, stdin: bytes = b"") -> bytes:
    cmd = ["docker", *args]
    return subprocess.run(  # noqa: S603  # fixed command
        cmd, input=stdin, check=True, capture_output=True, timeout=600
    ).stdout


def existing(run: Run) -> set[str]:
    out = run('psql -X -U "$POSTGRES_USER" -d postgres -Atc "SELECT datname FROM pg_database"', b"")
    return set(out.decode().split()) & set(DATABASES)


def load(run: Run, files: dict[str, bytes]) -> None:
    found = existing(run)
    if found:
        raise BackupError(f"refused: databases already exist: {', '.join(sorted(found))}")
    # Roles first. "already exists" (the superuser) is the only expected error.
    run('psql -X -q -U "$POSTGRES_USER" -d postgres', files["roles.sql"])
    for db in DATABASES:
        run(
            'pg_restore -U "$POSTGRES_USER" -C --exit-on-error -d postgres',
            files[f"{db}.dump"],
        )


def check(engine_for: Callable[[str], Engine], manifest: dict[str, Any], vault_key: bytes) -> None:
    for db, tables in COUNTED.items():
        with engine_for(db).connect() as c:
            for t in tables:
                n = int(c.execute(text(f"SELECT count(*) FROM {t}")).scalar_one())  # noqa: S608
                want = int(manifest["counts_before"][f"{db}.{t}"])
                if n < want:
                    raise BackupError(f"{db}.{t}: {n} rows, expected at least {want}")
                print(f"  {db}.{t}: {n} rows")
    report = verify(engine_for("gateway"), Anchor.parse(manifest["audit_anchor"]))
    if not report.ok:
        raise BackupError(f"audit chain broken: {report.reason}")
    print(f"  audit chain OK: {report.checked} events, matches the recorded anchor")
    cipher = VaultCipher(vault_key)
    with engine_for("vault").connect() as c:
        rows = c.execute(
            text("SELECT job_id::text, token, kind, nonce, ciphertext FROM vault_entries")
        ).all()
    for r in rows:  # decrypt every value; never print one
        cipher.open(r[0], r[1], r[2], bytes(r[3]), bytes(r[4]))
    print(f"  vault OK: {len(rows)} entries decrypt with the vault key")


def check_grants(engine_for: Callable[[str], Engine]) -> None:
    """The least-privilege rules must come back too, not just the rows."""
    cases = [
        ("gateway", "gateway_operator", "audit_events", "INSERT", False),
        ("gateway", "gateway_app", "audit_events", "INSERT", True),
        ("gateway", "gateway_app", "audit_events", "UPDATE", False),
        ("jobs", "jobs_console", "jobs", "UPDATE", False),
        ("jobs", "jobs_console", "jobs", "SELECT", True),
        ("vault", "vault_writer", "vault_entries", "SELECT", False),
        ("vault", "vault_reader", "vault_entries", "SELECT", True),
    ]
    for db, role, table, right, want in cases:
        with engine_for(db).connect() as c:
            got = c.execute(
                text("SELECT has_table_privilege(:r, :t, :p)"), {"r": role, "t": table, "p": right}
            ).scalar_one()
        if bool(got) is not want:
            raise BackupError(f"grants wrong after restore: {role} {right} on {db}.{table}")
    print(f"  grants OK: {len(cases)} checked")


def restore_test(file: Path) -> int:
    files, manifest = unpack(unseal(file.read_bytes(), load_backup_key()))
    password = secrets.token_urlsafe(24)
    name = f"invoice-clerk-restore-test-{secrets.token_hex(4)}"
    start = time.monotonic()
    docker(
        "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::5432",
        "-e", "POSTGRES_USER=postgres", "-e", f"POSTGRES_PASSWORD={password}",
        "--tmpfs", "/var/lib/postgresql", postgres_image(),
    )  # fmt: skip
    engines: dict[str, Engine] = {}
    try:
        port = int(docker("port", name, "5432/tcp").decode().split()[0].rsplit(":", 1)[1])

        def engine_for(db: str) -> Engine:
            url = URL.create("postgresql+psycopg", "postgres", password, "127.0.0.1", port, db)
            if db not in engines:
                engines[db] = create_engine(url)
            return engines[db]

        for _ in range(60):  # over TCP: the first-boot server only listens on the socket
            try:
                engine_for("postgres").connect().close()
                break
            except Exception:
                time.sleep(0.5)
        else:
            raise BackupError("throwaway Postgres did not start")

        def run(command: str, stdin: bytes) -> bytes:
            return docker("exec", "-i", name, "sh", "-c", command, stdin=stdin)

        load(run, files)
        check(engine_for, manifest, load_key(SECRETS / "vault_key"))
        check_grants(engine_for)
    finally:
        for e in engines.values():
            e.dispose()
        docker("rm", "-f", name)
    took = time.monotonic() - start
    print(f"restore test PASSED: {file.name} (backup of {manifest['created']}) in {took:.1f} s")
    return 0


def restore_live(file: Path) -> int:
    files, manifest = unpack(unseal(file.read_bytes(), load_backup_key()))
    running = set(compose("ps", "--services", "--status", "running").decode().split())
    if running - {"postgres"}:
        raise BackupError(f"stop these first: {', '.join(sorted(running - {'postgres'}))}")
    cmd = ["docker", "compose", "exec", "-T", "postgres", "sh", "-c"]

    def run(command: str, stdin: bytes) -> bytes:
        return subprocess.run(  # noqa: S603  # fixed command
            [*cmd, command], cwd=ROOT, input=stdin, check=True, capture_output=True, timeout=600
        ).stdout

    load(run, files)
    subprocess.run(
        ["docker", "compose", "run", "--rm", "--no-deps", "-T", "intake", "python", "-c",  # noqa: S607
         "import sys,tarfile; tarfile.open(fileobj=sys.stdin.buffer,mode='r|')"
         ".extractall('/', filter='data')"],
        cwd=ROOT, input=files["inbox.tar"], check=True, capture_output=True, timeout=600,
    )  # fmt: skip
    print(f"restored the backup of {manifest['created']}. Now: make up && make verify-audit")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["test", "live"])
    ap.add_argument("file", type=Path)
    a = ap.parse_args()
    try:
        return restore_test(a.file) if a.mode == "test" else restore_live(a.file)
    except (BackupError, subprocess.SubprocessError, OSError) as e:
        detail = str(e) if isinstance(e, BackupError) else type(e).__name__
        print(f"restore {a.mode} FAILED: {detail}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
