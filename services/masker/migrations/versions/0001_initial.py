"""Vault: encrypted token -> value per job.

Revision ID: 0001
Revises:
"""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

SQL = """
CREATE TABLE vault_entries (
    job_id      uuid NOT NULL,
    token       text NOT NULL CHECK (token ~ '^⟨[A-Z_]{2,16}_[0-9]{1,4}⟩$'),
    kind        text NOT NULL CHECK (kind ~ '^[A-Z_]{2,16}$'),
    nonce       bytea NOT NULL CHECK (length(nonce) = 12),
    ciphertext  bytea NOT NULL CHECK (length(ciphertext) BETWEEN 17 AND 4096),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, token)
);

-- Intake writes, the gateway reads. Nobody changes or deletes at runtime.
GRANT INSERT ON vault_entries TO vault_writer;
GRANT SELECT ON vault_entries TO vault_reader;
"""


def upgrade() -> None:
    op.execute(SQL)


def downgrade() -> None:
    op.execute("DROP TABLE vault_entries")
