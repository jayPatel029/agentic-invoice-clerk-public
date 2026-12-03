"""Vault (M5, security-critical): encrypted token -> value store, one writer, one reader.

Promises tested here:
- values round-trip through AES-256-GCM; the database never holds the plain value;
- intake's role can only INSERT (it cannot read the vault back); the gateway's role can only SELECT;
- a row copied to another job or token does not decrypt (the job and token are bound in);
- the wrong key does not decrypt;
- writing the same document twice is harmless.
"""

import uuid
from pathlib import Path

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError

from services.masker.masker import mask
from services.masker.vault import VaultCipher, VaultError, VaultReader, VaultWriter, load_key
from tests.integration.vault.conftest import KEY

pytestmark = pytest.mark.integration

DOC = "IBAN DE44 5001 0517 5407 3249 31\nAttn: Jonas Weber\nmail jonas@birch.example"


def job() -> str:
    return str(uuid.uuid4())


def test_round_trip(vault_writer: Engine, vault_reader: Engine) -> None:
    j, r = job(), mask(DOC)
    VaultWriter(vault_writer, VaultCipher(KEY)).put(j, r)
    reader = VaultReader(vault_reader, VaultCipher(KEY))
    for token, value in r.values.items():
        assert reader.get(j, token) == value
    assert reader.get(j, "⟨IBAN_9⟩") is None


def test_database_holds_no_plain_values(vault_writer: Engine, vault_owner: Engine) -> None:
    VaultWriter(vault_writer, VaultCipher(KEY)).put(job(), mask(DOC))
    with vault_owner.connect() as c:
        dump = " ".join(
            repr(tuple(row)) for row in c.execute(text("SELECT * FROM vault_entries")).all()
        )
    for plain in ("DE44", "5001", "Jonas", "Weber", "jonas@birch"):
        assert plain not in dump


def test_writer_cannot_read(vault_writer: Engine) -> None:
    VaultWriter(vault_writer, VaultCipher(KEY)).put(job(), mask(DOC))
    with pytest.raises(ProgrammingError, match="permission denied"), vault_writer.connect() as c:
        c.execute(text("SELECT ciphertext FROM vault_entries")).all()


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO vault_entries (job_id, token, kind, nonce, ciphertext) "
        "VALUES (gen_random_uuid(), '⟨IBAN_1⟩', 'IBAN', '\\x000000000000000000000000', '\\x00')",
        "UPDATE vault_entries SET kind = 'X'",
        "DELETE FROM vault_entries",
    ],
)
def test_reader_cannot_write(vault_reader: Engine, sql: str) -> None:
    with pytest.raises(ProgrammingError, match="permission denied"), vault_reader.begin() as c:
        c.execute(text(sql))


def test_writer_cannot_change_or_delete(vault_writer: Engine) -> None:
    VaultWriter(vault_writer, VaultCipher(KEY)).put(job(), mask(DOC))
    for sql in ("UPDATE vault_entries SET kind = 'X'", "DELETE FROM vault_entries"):
        with pytest.raises(ProgrammingError, match="permission denied"), vault_writer.begin() as c:
            c.execute(text(sql))


def test_row_moved_to_another_job_does_not_decrypt(
    vault_writer: Engine, vault_reader: Engine, vault_owner: Engine
) -> None:
    a, b = job(), job()
    VaultWriter(vault_writer, VaultCipher(KEY)).put(a, mask(DOC))
    with vault_owner.begin() as c:  # an attacker with DB write access copies a row
        c.execute(
            text(
                "INSERT INTO vault_entries (job_id, token, kind, nonce, ciphertext) "
                "SELECT :b, token, kind, nonce, ciphertext FROM vault_entries WHERE job_id = :a"
            ),
            {"a": a, "b": b},
        )
    with pytest.raises(VaultError):
        VaultReader(vault_reader, VaultCipher(KEY)).get(b, "⟨IBAN_1⟩")


def test_row_moved_to_another_token_does_not_decrypt(
    vault_writer: Engine, vault_reader: Engine, vault_owner: Engine
) -> None:
    j = job()
    VaultWriter(vault_writer, VaultCipher(KEY)).put(j, mask(DOC))
    with vault_owner.begin() as c:  # swap: the IBAN row now claims to be the email
        c.execute(
            text(
                "UPDATE vault_entries SET ciphertext = (SELECT ciphertext FROM vault_entries "
                "WHERE job_id = :j AND token = '⟨IBAN_1⟩'), nonce = (SELECT nonce FROM "
                "vault_entries WHERE job_id = :j AND token = '⟨IBAN_1⟩') "
                "WHERE job_id = :j AND token = '⟨EMAIL_1⟩'"
            ),
            {"j": j},
        )
    with pytest.raises(VaultError):
        VaultReader(vault_reader, VaultCipher(KEY)).get(j, "⟨EMAIL_1⟩")


def test_wrong_key_does_not_decrypt(vault_writer: Engine, vault_reader: Engine) -> None:
    j = job()
    VaultWriter(vault_writer, VaultCipher(KEY)).put(j, mask(DOC))
    with pytest.raises(VaultError):
        VaultReader(vault_reader, VaultCipher(bytes(32))).get(j, "⟨IBAN_1⟩")


def test_writing_the_same_document_twice_is_harmless(
    vault_writer: Engine, vault_reader: Engine
) -> None:
    j, r = job(), mask(DOC)
    w = VaultWriter(vault_writer, VaultCipher(KEY))
    w.put(j, r)
    w.put(j, r)  # intake crashed after the vault write and scanned the file again
    assert VaultReader(vault_reader, VaultCipher(KEY)).get(j, "⟨IBAN_1⟩") == r.values["⟨IBAN_1⟩"]


def test_load_key(tmp_path: Path) -> None:
    import base64

    good = tmp_path / "k"
    good.write_text(base64.urlsafe_b64encode(KEY).decode() + "\n")
    assert load_key(good) == KEY
    bad = tmp_path / "bad"
    bad.write_text(base64.urlsafe_b64encode(b"short").decode())
    with pytest.raises(VaultError):
        load_key(bad)
    with pytest.raises(VaultError):
        load_key(tmp_path / "missing")
