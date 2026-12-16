-- Optional PostgreSQL row-level security (RLS) hardening.
--
-- The application is designed so that PostgreSQL is the target runtime. The
-- FastAPI layer already enforces ownership rules (see app/services/accounts.py),
-- but a defence-in-depth deployment should also enforce them in the database.
--
-- This script is NOT applied automatically because the demo also runs on SQLite
-- and because enabling RLS requires the application to set per-request session
-- variables. Wire it up as follows before production use:
--
--   1. Create the application role and run the app as it (not as the owner):
--        CREATE ROLE dbi_app LOGIN PASSWORD '...' NOINHERIT;
--        GRANT USAGE ON SCHEMA public TO dbi_app;
--        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO dbi_app;
--        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO dbi_app;
--
--   2. The application sets per-request identity automatically when
--      DB_RLS_CONTEXT=1 (backend/app/db.py). Unauthenticated requests start as
--      app.role='service'; after authentication app.user_id/app.role/
--      app.branch_id are set for every transaction:
--        SET LOCAL app.user_id   = '<uuid>';
--        SET LOCAL app.role      = 'customer';
--        SET LOCAL app.branch_id = '<uuid>';
--
--   3. Apply this file as the table owner (a migration role), e.g.
--        psql "$DATABASE_URL" -f sql/rls.sql
--
--   4. Verify with:  SELECT * FROM accounts;  as dbi_app with and without context.
--
-- Notes
--  * FORCE ROW LEVEL SECURITY makes policies apply to the table owner too; the
--    seed/migration paths must therefore run as a role with BYPASSRLS or before
--    RLS is enabled.
--  * Audit rows are written by the application; append-only triggers from
--    app/db.py remain the primary integrity control.

-- ---------------------------------------------------------------------------
-- Context helpers
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION dbi_ctx(key text) RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT nullif(current_setting('app.' || key, true), '')
$$;

CREATE OR REPLACE FUNCTION dbi_see_all() RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT coalesce(dbi_ctx('role') IN ('compliance', 'auditor', 'admin'), false)
$$;

CREATE OR REPLACE FUNCTION dbi_can_see_account(target text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT EXISTS (
        SELECT 1
          FROM accounts a
         WHERE a.id = target
           AND (
                dbi_see_all()
             OR (dbi_ctx('role') = 'customer' AND a.user_id = dbi_ctx('user_id'))
             OR (dbi_ctx('role') IN ('teller', 'manager') AND a.branch_id = dbi_ctx('branch_id'))
           )
    )
$$;

CREATE OR REPLACE FUNCTION dbi_can_see_transaction(target text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT EXISTS (
        SELECT 1
          FROM ledger_transactions t
         WHERE t.id = target
           AND (
                dbi_see_all()
             OR dbi_can_see_account(t.source_account_id)
             OR dbi_can_see_account(t.destination_account_id)
           )
    )
$$;

-- ---------------------------------------------------------------------------
-- Accounts: owner, branch staff, or compliance/auditor.
-- ---------------------------------------------------------------------------
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE accounts FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS accounts_select ON accounts;
CREATE POLICY accounts_select ON accounts FOR SELECT
USING (
    dbi_see_all()
    OR (dbi_ctx('role') = 'customer' AND user_id = dbi_ctx('user_id'))
    OR (dbi_ctx('role') IN ('teller', 'manager') AND branch_id = dbi_ctx('branch_id'))
);

DROP POLICY IF EXISTS accounts_write ON accounts;
CREATE POLICY accounts_write ON accounts FOR ALL
USING (dbi_ctx('role') IN ('admin', 'manager'))
WITH CHECK (dbi_ctx('role') IN ('admin', 'manager'));

-- ---------------------------------------------------------------------------
-- Ledger: visible through either side of the transaction. Never mutable.
-- ---------------------------------------------------------------------------
ALTER TABLE ledger_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger_transactions FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS ledger_transactions_select ON ledger_transactions;
CREATE POLICY ledger_transactions_select ON ledger_transactions FOR SELECT
USING (
    dbi_see_all()
    OR dbi_can_see_account(source_account_id)
    OR dbi_can_see_account(destination_account_id)
);

DROP POLICY IF EXISTS ledger_transactions_insert ON ledger_transactions;
CREATE POLICY ledger_transactions_insert ON ledger_transactions FOR INSERT
WITH CHECK (
    dbi_ctx('role') IN ('customer', 'teller', 'manager', 'compliance', 'admin')
    AND (dbi_can_see_account(source_account_id) OR dbi_can_see_account(destination_account_id))
);

ALTER TABLE ledger_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger_entries FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS ledger_entries_select ON ledger_entries;
CREATE POLICY ledger_entries_select ON ledger_entries FOR SELECT
USING (dbi_see_all() OR dbi_can_see_account(account_id));

DROP POLICY IF EXISTS ledger_entries_insert ON ledger_entries;
CREATE POLICY ledger_entries_insert ON ledger_entries FOR INSERT
WITH CHECK (dbi_can_see_account(account_id));

-- Holds and approvals follow the account/transaction visibility rules.
ALTER TABLE holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE holds FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS holds_select ON holds;
CREATE POLICY holds_select ON holds FOR SELECT
USING (dbi_see_all() OR dbi_can_see_account(account_id));
DROP POLICY IF EXISTS holds_write ON holds;
CREATE POLICY holds_write ON holds FOR ALL
USING (dbi_ctx('role') IN ('customer', 'teller', 'manager', 'admin'))
WITH CHECK (dbi_can_see_account(account_id));

ALTER TABLE approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE approvals FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS approvals_select ON approvals;
CREATE POLICY approvals_select ON approvals FOR SELECT
USING (
    dbi_ctx('role') IN ('manager', 'compliance', 'auditor', 'admin')
    OR requested_by = dbi_ctx('user_id')
);
DROP POLICY IF EXISTS approvals_write ON approvals;
CREATE POLICY approvals_write ON approvals FOR ALL
USING (dbi_ctx('role') IN ('manager', 'customer', 'teller'))
WITH CHECK (dbi_ctx('role') IN ('manager', 'customer', 'teller'));

-- ---------------------------------------------------------------------------
-- Payees: a customer sees only their own; staff/auditors may inspect all.
-- ---------------------------------------------------------------------------
ALTER TABLE payees ENABLE ROW LEVEL SECURITY;
ALTER TABLE payees FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS payees_select ON payees;
CREATE POLICY payees_select ON payees FOR SELECT
USING (dbi_ctx('role') <> 'customer' OR user_id = dbi_ctx('user_id'));
DROP POLICY IF EXISTS payees_write ON payees;
CREATE POLICY payees_write ON payees FOR ALL
USING (dbi_ctx('role') = 'customer' AND user_id = dbi_ctx('user_id'))
WITH CHECK (dbi_ctx('role') = 'customer' AND user_id = dbi_ctx('user_id'));

-- ---------------------------------------------------------------------------
-- Audit and users: read-only scoping. Writes still happen through the app role;
-- append-only triggers and the hash chain protect integrity.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_log_select ON audit_log;
CREATE POLICY audit_log_select ON audit_log FOR SELECT
USING (dbi_ctx('role') IN ('admin', 'auditor', 'compliance', 'manager'));

-- Every authenticated/service identity may append audit rows; the append-only
-- trigger (app/db.py) still blocks UPDATE/DELETE.
DROP POLICY IF EXISTS audit_log_insert ON audit_log;
CREATE POLICY audit_log_insert ON audit_log FOR INSERT
WITH CHECK (dbi_ctx('role') IS NOT NULL);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS users_select ON users;
CREATE POLICY users_select ON users FOR SELECT
USING (dbi_ctx('role') IN ('admin', 'service') OR id = dbi_ctx('user_id'));

-- Registration and auth flows run as the low-privilege 'service' identity.
DROP POLICY IF EXISTS users_insert ON users;
CREATE POLICY users_insert ON users FOR INSERT
WITH CHECK (dbi_ctx('role') IN ('service', 'admin'));

DROP POLICY IF EXISTS users_update ON users;
CREATE POLICY users_update ON users FOR UPDATE
USING (dbi_ctx('role') IN ('service', 'admin') OR id = dbi_ctx('user_id'))
WITH CHECK (dbi_ctx('role') IN ('service', 'admin') OR id = dbi_ctx('user_id'));

-- Fraud scores are operational metadata; only compliance/audit/manager may read.
ALTER TABLE fraud_scores ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud_scores FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fraud_scores_select ON fraud_scores;
CREATE POLICY fraud_scores_select ON fraud_scores FOR SELECT
USING (dbi_ctx('role') IN ('manager', 'compliance', 'auditor', 'admin'));
DROP POLICY IF EXISTS fraud_scores_insert ON fraud_scores;
CREATE POLICY fraud_scores_insert ON fraud_scores FOR INSERT
WITH CHECK (dbi_ctx('role') IN ('customer', 'teller', 'manager', 'admin'));

-- ---------------------------------------------------------------------------
-- EOD reconciliation snapshots: read by finance/audit, written by admin/compliance.
-- ---------------------------------------------------------------------------
ALTER TABLE eod_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE eod_runs FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS eod_runs_select ON eod_runs;
CREATE POLICY eod_runs_select ON eod_runs FOR SELECT
USING (dbi_ctx('role') IN ('admin', 'compliance', 'auditor'));
DROP POLICY IF EXISTS eod_runs_insert ON eod_runs;
CREATE POLICY eod_runs_insert ON eod_runs FOR INSERT
WITH CHECK (dbi_ctx('role') IN ('admin', 'compliance'));
