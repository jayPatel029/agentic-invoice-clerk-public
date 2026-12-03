"""Pipeline step 8: resolve vault tokens to real values (M5, security-critical).

Rules:
- Only fields listed in the tool's `resolve_fields` policy are touched. Every other field
  keeps its tokens as plain text.
- A field is resolved only if it is exactly one whole token (`⟨IBAN_1⟩`), never a token
  inside other text.
- Tokens are looked up for the calling job only: the job UUID is the part of the gateway
  job id before ':' (`<job uuid>:<attempt>`). A job id that is not a UUID resolves nothing.
- The resolved value must still pass the field's plain-text rule.
- The audit log is written before this step (step 7), so it holds the token, not the value.

Refusals are BackendError, which the pipeline audits and returns as a tool error:
`unknown_token` (no such token for this job, or the value is not a valid field) and
`token_unreadable` (the stored entry failed authentication: tampering or wrong key; logged
as an ALERT).

Does NOT protect against: the agent naming another job's UUID. It would get only a
verdict (match / mismatch / unverified) for that job's account, never the value, and it
cannot learn other job UUIDs from its own inputs.
"""

import logging
import re
import uuid
from typing import Protocol

from services.gateway.adapters.base import BackendError
from services.gateway.tools import MASK_PLACEHOLDER, PLAIN_BANK_TEXT, Args

log = logging.getLogger("gateway.vault")

_TOKEN = re.compile(MASK_PLACEHOLDER)
_PLAIN = re.compile(PLAIN_BANK_TEXT)


class TamperedToken(Exception):
    """The vault entry exists but failed authentication."""


class TokenStore(Protocol):
    def get(self, job_id: str, token: str) -> str | None:
        """The value, None if unknown; raise TamperedToken if it fails authentication."""
        ...


def job_uuid(gateway_job_id: str | None) -> str | None:
    if not gateway_job_id:
        return None
    head = gateway_job_id.split(":", 1)[0]
    try:
        return str(uuid.UUID(head)) if len(head) == 36 else None
    except ValueError:
        return None


class VaultTokenResolver:
    def __init__(self, store: TokenStore) -> None:
        self.store = store

    def resolve(
        self, tool: str, args: Args, allowed_fields: tuple[str, ...], job_id: str | None
    ) -> Args:
        updates: dict[str, str] = {}
        for name in allowed_fields:
            value = getattr(args, name, None)
            if not isinstance(value, str) or not _TOKEN.match(value):
                continue
            job = job_uuid(job_id)
            if job is None:
                raise BackendError("unknown_token")
            try:
                real = self.store.get(job, value)
            except TamperedToken:
                log.critical("ALERT vault_entry_failed_authentication tool=%s job=%s", tool, job)
                raise BackendError("token_unreadable") from None
            if real is None or not _PLAIN.match(real):
                raise BackendError("unknown_token")
            updates[name] = real
        return args.model_copy(update=updates) if updates else args


class VaultReaderStore:
    """TokenStore backed by the vault database (services.masker.vault.VaultReader)."""

    def __init__(self, reader: "VaultReaderLike") -> None:
        self.reader = reader

    def get(self, job_id: str, token: str) -> str | None:
        from services.masker.vault import VaultError

        try:
            return self.reader.get(job_id, token)
        except VaultError:
            raise TamperedToken from None


class VaultReaderLike(Protocol):
    def get(self, job_id: str, token: str) -> str | None: ...
