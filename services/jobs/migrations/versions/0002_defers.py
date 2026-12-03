"""Deferrals: back-pressure (rate limit, kill switch) delays a job without using an attempt.

Revision ID: 0002
Revises: 0001
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE jobs ADD COLUMN defers integer NOT NULL DEFAULT 0 CHECK (defers >= 0)")


def downgrade() -> None:
    op.execute("ALTER TABLE jobs DROP COLUMN defers")
