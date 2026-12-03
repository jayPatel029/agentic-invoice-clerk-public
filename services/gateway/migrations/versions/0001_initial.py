"""Gateway schema: audit chain, kill switch, approvals. Roles and guard triggers.

Revision ID: 0001
Revises:
"""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

UPGRADE = r"""
-- ---------------------------------------------------------------- audit log
CREATE TABLE audit_events (
    seq          bigint PRIMARY KEY CHECK (seq >= 1),
    time         timestamptz NOT NULL,
    stage        text NOT NULL CHECK (stage IN ('decision', 'intent', 'outcome')),
    agent        text,
    job_id       text,
    tool         text NOT NULL,
    args         text NOT NULL,            -- canonical JSON, exactly as hashed
    decision     text NOT NULL CHECK (decision IN ('allow', 'require_approval', 'deny')),
    rule         text NOT NULL,
    policy_hash  text,
    outcome      text,
    approval_id  text,
    prev_hash    char(64) NOT NULL,
    hash         char(64) NOT NULL UNIQUE
);

-- Append-only, even for the table owner, unless the owner deliberately lifts the trigger.
-- That is why the log is tamper-EVIDENT (hash chain + anchor), not tamper-proof.
CREATE FUNCTION audit_no_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only (% refused)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_no_update_delete BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_no_change();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_no_change();

-- ---------------------------------------------------------------- kill switch
CREATE TABLE kill_switch_events (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    time     timestamptz NOT NULL DEFAULT now(),
    engaged  boolean NOT NULL,
    reason   text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    actor    text NOT NULL DEFAULT current_user
);

CREATE FUNCTION kill_switch_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    NEW.actor := current_user;          -- who did it is recorded by the database, not the caller
    NEW.time := now();
    IF NOT NEW.engaged AND current_user <> 'gateway_operator' THEN
        RAISE EXCEPTION 'only an operator may release the kill switch'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER kill_switch_guard BEFORE INSERT ON kill_switch_events
    FOR EACH ROW EXECUTE FUNCTION kill_switch_guard();

-- ---------------------------------------------------------------- approvals
CREATE TABLE approvals (
    id              uuid PRIMARY KEY,
    agent           text NOT NULL,
    job_id          text NOT NULL,
    tool            text NOT NULL,
    args            text NOT NULL,          -- canonical JSON
    record_version  text,
    binding_hash    char(64) NOT NULL,
    reason_rule     text NOT NULL,
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL CHECK (expires_at > created_at),
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'rejected', 'used')),
    decided_by      text,
    decided_at      timestamptz,
    used_at         timestamptz
);

CREATE FUNCTION approvals_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending' OR NEW.decided_by IS NOT NULL OR NEW.used_at IS NOT NULL THEN
            RAISE EXCEPTION 'approvals must be created as pending' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;

    IF (NEW.id, NEW.agent, NEW.job_id, NEW.tool, NEW.args, NEW.record_version, NEW.binding_hash,
        NEW.reason_rule, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.id, OLD.agent, OLD.job_id, OLD.tool, OLD.args, OLD.record_version, OLD.binding_hash,
        OLD.reason_rule, OLD.created_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'approval binding fields are immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected') THEN
        IF current_user <> 'gateway_operator' THEN
            RAISE EXCEPTION 'only an operator may decide an approval' USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF OLD.expires_at <= now() THEN
            RAISE EXCEPTION 'approval has expired' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.decided_by IS NULL OR length(NEW.decided_by) = 0 THEN
            RAISE EXCEPTION 'decided_by is required' USING ERRCODE = 'check_violation';
        END IF;
        NEW.decided_at := now();
        NEW.used_at := NULL;
    ELSIF OLD.status = 'approved' AND NEW.status = 'used' THEN
        IF current_user <> 'gateway_app' THEN
            RAISE EXCEPTION 'only the gateway may consume an approval' USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF OLD.expires_at <= now() THEN
            RAISE EXCEPTION 'approval has expired' USING ERRCODE = 'check_violation';
        END IF;
        NEW.used_at := now();
        NEW.decided_by := OLD.decided_by;
        NEW.decided_at := OLD.decided_at;
    ELSE
        RAISE EXCEPTION 'approval status % -> % not allowed', OLD.status, NEW.status
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER approvals_guard BEFORE INSERT OR UPDATE ON approvals
    FOR EACH ROW EXECUTE FUNCTION approvals_guard();
CREATE FUNCTION approvals_no_delete() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'approvals are never deleted' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
    FOR EACH ROW EXECUTE FUNCTION approvals_no_delete();

-- ---------------------------------------------------------------- grants
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

GRANT SELECT, INSERT ON audit_events TO gateway_app;
GRANT SELECT ON audit_events TO gateway_operator;

GRANT SELECT ON kill_switch_events TO gateway_app, gateway_operator;
GRANT INSERT (engaged, reason) ON kill_switch_events TO gateway_app, gateway_operator;

GRANT SELECT ON approvals TO gateway_app, gateway_operator;
GRANT INSERT (id, agent, job_id, tool, args, record_version, binding_hash, reason_rule,
              created_at, expires_at) ON approvals TO gateway_app;
GRANT UPDATE (status) ON approvals TO gateway_app;
GRANT UPDATE (status, decided_by) ON approvals TO gateway_operator;
"""

DOWNGRADE = """
DROP TABLE IF EXISTS approvals;
DROP TABLE IF EXISTS kill_switch_events;
DROP TABLE IF EXISTS audit_events;
DROP FUNCTION IF EXISTS approvals_guard();
DROP FUNCTION IF EXISTS approvals_no_delete();
DROP FUNCTION IF EXISTS kill_switch_guard();
DROP FUNCTION IF EXISTS audit_no_change();
"""


def upgrade() -> None:
    op.execute(UPGRADE)


def downgrade() -> None:
    op.execute(DOWNGRADE)
