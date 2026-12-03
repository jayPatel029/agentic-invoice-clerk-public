"""Bank account check function: compare in the database, reveal only the result.

Revision ID: 0002
Revises: 0001
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

# SECURITY DEFINER: runs as the table owner, so callers need no SELECT on account_number.
# Fixed search_path so a caller cannot shadow objects. Returns one word, never the stored value.
FUNCTION = r"""
CREATE FUNCTION bank_account_check(p_supplier integer, p_account text, p_bank_code text)
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
  WITH n AS (
    SELECT regexp_replace(upper(p_account), '[^0-9A-Z]', '', 'g') AS acct,
           nullif(regexp_replace(upper(coalesce(p_bank_code, '')), '[^0-9A-Z]', '', 'g'), '') AS code
  ), hits AS (
    SELECT b.verified
    FROM public.supplier_bank_accounts b, n
    WHERE b.supplier_id = p_supplier
      AND regexp_replace(upper(b.account_number), '[^0-9A-Z]', '', 'g') = n.acct
      AND (n.code IS NULL OR regexp_replace(upper(b.bank_code), '[^0-9A-Z]', '', 'g') = n.code)
  )
  SELECT CASE
    WHEN EXISTS (SELECT 1 FROM hits WHERE verified) THEN 'match'
    WHEN EXISTS (SELECT 1 FROM hits) THEN 'unverified'
    ELSE 'mismatch'
  END
$$;
REVOKE ALL ON FUNCTION bank_account_check(integer, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bank_account_check(integer, text, text) TO agent_limited, approver;
"""


def upgrade() -> None:
    op.execute(FUNCTION)


def downgrade() -> None:
    op.execute("DROP FUNCTION bank_account_check(integer, text, text)")
