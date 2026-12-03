"""API client authentication. Tokens are random secrets; only their SHA-256 is stored."""

import hashlib
import secrets
from enum import StrEnum


class Role(StrEnum):
    """Ledger roles. Each value is also the name of a Postgres NOLOGIN role."""

    AGENT_LIMITED = "agent_limited"
    APPROVER = "approver"
    FINANCE_ADMIN = "finance_admin"


def hash_token(token: str) -> str:
    # Plain SHA-256 is enough: tokens are long random values, not human passwords,
    # so there is nothing to brute-force from the hash.
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)
