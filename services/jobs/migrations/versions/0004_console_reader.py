"""M6: the approval console reads jobs through jobs_console (SELECT only, D-066).

Revision ID: 0004
Revises: 0003
"""

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("GRANT SELECT ON jobs, job_events TO jobs_console")


def downgrade() -> None:
    op.execute("REVOKE SELECT ON jobs, job_events FROM jobs_console")
