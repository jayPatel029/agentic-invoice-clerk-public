"""Encrypted backups (D-072): confidential, tamper-evident, no keys inside."""

import os
import subprocess
from pathlib import Path

import pytest

from ops import backup
from ops.alerts import ROOT
from ops.backup import BackupError, pack, seal, unpack, unseal

KEY = bytes(range(32))
FILES = {"ledger.dump": b"PLANTED-50200041271935", "roles.sql": b"CREATE ROLE x;"}


def test_round_trip_and_nothing_readable() -> None:
    blob = seal(pack(FILES, {"audit_anchor": "1:a"}), KEY)
    assert b"PLANTED" not in blob and b"ledger.dump" not in blob
    files, manifest = unpack(unseal(blob, KEY))
    assert files == FILES and manifest["audit_anchor"] == "1:a"


@pytest.mark.parametrize("where", [0, 5, 20, -1])
def test_any_changed_byte_is_detected(where: int) -> None:
    blob = bytearray(seal(pack(FILES, {}), KEY))
    blob[where] ^= 1
    with pytest.raises(BackupError):
        unseal(bytes(blob), KEY)


def test_wrong_key_and_truncation_are_refused() -> None:
    blob = seal(pack(FILES, {}), KEY)
    with pytest.raises(BackupError):
        unseal(blob, bytes(32))
    for cut in (0, 10, len(blob) // 2):
        with pytest.raises(BackupError):
            unseal(blob[:cut], KEY)


def test_failed_backup_leaves_no_file_and_writes_an_alert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken() -> dict[str, bytes]:
        raise subprocess.CalledProcessError(1, "pg_dump")

    monkeypatch.setattr(backup, "collect", broken)
    monkeypatch.setattr(backup, "load_backup_key", lambda: KEY)
    alerts = tmp_path / "logs" / "alerts.log"
    assert backup.run(tmp_path / "out", alerts) == 1
    assert list((tmp_path / "out").glob("*")) == []
    assert '"code": "backup_failed"' in alerts.read_text()


def test_backup_file_is_private_and_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup, "collect", lambda: FILES)
    monkeypatch.setattr(backup, "facts", lambda: {"audit_anchor": "1:a"})
    monkeypatch.setattr(backup, "load_backup_key", lambda: KEY)
    assert backup.run(tmp_path / "out", tmp_path / "logs" / "alerts.log") == 0
    (f,) = (tmp_path / "out").glob("*.enc")
    assert os.stat(f).st_mode & 0o777 == 0o600
    assert unpack(unseal(f.read_bytes(), KEY))[0] == FILES


def test_key_copy_refuses_a_folder_inside_the_project(tmp_path: Path) -> None:
    with pytest.raises(BackupError, match="outside"):
        backup.copy_keys(ROOT / "backups")
    with pytest.raises(BackupError, match="outside"):
        backup.copy_keys(ROOT / "data" / ".." / "backups")


def test_key_copy_never_overwrites(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "secrets"
    src.mkdir()
    for n in ("vault_key", "backup_key"):
        (src / n).write_text("k")
    monkeypatch.setattr(backup, "SECRETS", src)
    dest = tmp_path / "keys"
    backup.copy_keys(dest)
    assert os.stat(dest / "vault_key").st_mode & 0o777 == 0o600
    with pytest.raises(BackupError, match="exists"):
        backup.copy_keys(dest)


def test_restore_refuses_when_a_database_exists() -> None:
    from ops.restore import load

    ran: list[str] = []

    def run(command: str, stdin: bytes) -> bytes:
        ran.append(command)
        return b"postgres\nledger\n"

    with pytest.raises(BackupError, match="already exist: ledger"):
        load(run, FILES)
    assert len(ran) == 1  # only the question was asked; nothing was changed
