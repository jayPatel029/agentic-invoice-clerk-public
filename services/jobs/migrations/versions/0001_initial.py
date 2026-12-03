"""Jobs queue: one row per source document, state history kept by a trigger.

Revision ID: 0001
Revises:
"""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

STATES = (
    "received",
    "extracted",
    "masked",
    "processing",
    "done",
    "awaiting_approval",
    "needs_review",
    "failed",
    "quarantined",
)
STATE_LIST = ", ".join(f"'{s}'" for s in STATES)

SQL = """
CREATE TABLE jobs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source_sha256   text NOT NULL UNIQUE CHECK (source_sha256 ~ '^[0-9a-f]{64}$'),
    filename        text NOT NULL CHECK (length(filename) BETWEEN 1 AND 255),
    size_bytes      integer NOT NULL CHECK (size_bytes >= 0),
    pages           integer CHECK (pages >= 0),
    state           text NOT NULL DEFAULT 'received' CHECK (state IN (__STATES__)),
    attempts        integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts    integer NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease_owner     text,
    lease_until     timestamptz,
    text            text,
    masked_text     text,
    bill_id         integer,
    approval_id     text,
    reasons         text[] NOT NULL DEFAULT '{}',
    result          jsonb,
    last_error      text CHECK (length(last_error) <= 500),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK ((state = 'processing') = (lease_owner IS NOT NULL AND lease_until IS NOT NULL))
);
CREATE INDEX jobs_ready ON jobs (state, next_attempt_at);

CREATE TABLE job_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id     uuid NOT NULL REFERENCES jobs(id),
    time       timestamptz NOT NULL DEFAULT now(),
    from_state text,
    to_state   text NOT NULL,
    attempt    integer NOT NULL,
    detail     text
);

CREATE FUNCTION jobs_touch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END $$;
CREATE TRIGGER jobs_touch BEFORE UPDATE ON jobs FOR EACH ROW EXECUTE FUNCTION jobs_touch();

-- AFTER: the job row exists, so the foreign key holds.
CREATE FUNCTION jobs_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.state IS DISTINCT FROM OLD.state THEN
        INSERT INTO job_events (job_id, from_state, to_state, attempt, detail)
        VALUES (NEW.id, CASE WHEN TG_OP = 'UPDATE' THEN OLD.state END, NEW.state, NEW.attempts,
                left(NEW.last_error, 500));
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER jobs_history AFTER INSERT OR UPDATE ON jobs FOR EACH ROW EXECUTE FUNCTION jobs_history();

GRANT SELECT, INSERT, UPDATE ON jobs TO jobs_app;
GRANT SELECT, INSERT ON job_events TO jobs_app;
"""


def upgrade() -> None:
    op.execute(SQL.replace("__STATES__", STATE_LIST))  # fixed tuple, not input


def downgrade() -> None:
    op.execute(
        "DROP TABLE job_events; DROP TABLE jobs; DROP FUNCTION jobs_history(); DROP FUNCTION jobs_touch();"
    )
