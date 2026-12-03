"""Vault: masked values, encrypted, keyed by (job, token) (M5, security-critical).

Encryption: AES-256-GCM with a random 96-bit nonce per row. The associated data binds each
ciphertext to its job, token and kind, so a row copied to another job or swapped with another
token fails authentication instead of decrypting to the wrong value.

Roles: intake writes with `vault_writer` (INSERT only); the gateway reads with `vault_reader`
(SELECT only). The key comes from a file (`/run/secrets/vault_key`, base64url of 32 bytes)
mounted only into those two containers.

Does NOT protect against: a compromised gateway (it holds the key and the reader login), or
someone with both the key file and a database copy.
"""

import base64
import binascii
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import Engine, text

from services.masker.masker import MaskResult


class VaultError(Exception):
    """Key missing or malformed, or a stored value failed authentication."""


def load_key(path: Path) -> bytes:
    try:
        raw = path.read_text().strip()
    except OSError as e:
        raise VaultError(f"vault key not readable: {type(e).__name__}") from None
    try:
        key = base64.urlsafe_b64decode(raw)
    except (binascii.Error, ValueError):
        raise VaultError("vault key is not base64") from None
    if len(key) != 32:
        raise VaultError("vault key must be 32 bytes")
    return key


class VaultCipher:
    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise VaultError("vault key must be 32 bytes")
        self._aead = AESGCM(key)

    @staticmethod
    def _aad(job_id: str, token: str, kind: str) -> bytes:
        return f"vault-v1|{job_id}|{token}|{kind}".encode()

    def seal(self, job_id: str, token: str, kind: str, value: str) -> tuple[bytes, bytes]:
        nonce = os.urandom(12)
        return nonce, self._aead.encrypt(nonce, value.encode(), self._aad(job_id, token, kind))

    def open(self, job_id: str, token: str, kind: str, nonce: bytes, ct: bytes) -> str:
        try:
            return self._aead.decrypt(nonce, ct, self._aad(job_id, token, kind)).decode()
        except InvalidTag:
            raise VaultError("vault entry failed authentication") from None


class VaultWriter:
    def __init__(self, engine: Engine, cipher: VaultCipher) -> None:
        self.engine = engine
        self.cipher = cipher

    def put(self, job_id: str, masked: MaskResult) -> int:
        """Store every token of one document. Re-running for the same job is harmless:
        existing rows are kept (masking is deterministic, so they hold the same values)."""
        rows = []
        for token, value in masked.values.items():
            kind = masked.kinds[token]
            nonce, ct = self.cipher.seal(job_id, token, kind, value)
            rows.append({"j": job_id, "t": token, "k": kind, "n": nonce, "c": ct})
        if rows:
            with self.engine.begin() as c:
                c.execute(
                    text(
                        "INSERT INTO vault_entries (job_id, token, kind, nonce, ciphertext) "
                        "VALUES (:j, :t, :k, :n, :c) ON CONFLICT DO NOTHING"  # no target: needs no SELECT
                    ),
                    rows,
                )
        return len(rows)


class VaultReader:
    def __init__(self, engine: Engine, cipher: VaultCipher) -> None:
        self.engine = engine
        self.cipher = cipher

    def get(self, job_id: str, token: str) -> str | None:
        with self.engine.connect() as c:
            row = c.execute(
                text(
                    "SELECT kind, nonce, ciphertext FROM vault_entries "
                    "WHERE job_id = :j AND token = :t"
                ),
                {"j": job_id, "t": token},
            ).first()
        if row is None:
            return None
        return self.cipher.open(job_id, token, row.kind, bytes(row.nonce), bytes(row.ciphertext))
