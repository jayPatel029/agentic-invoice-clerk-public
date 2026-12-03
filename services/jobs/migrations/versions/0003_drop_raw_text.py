"""M5 masking: the jobs DB keeps only masked text. Drop the raw extracted text.

Revision ID: 0003
Revises: 0002
"""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE jobs DROP COLUMN text")


def downgrade() -> None:
    op.execute("ALTER TABLE jobs ADD COLUMN text text")  # data is not restored
