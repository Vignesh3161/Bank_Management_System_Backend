"""Database engine, session factory and Postgres hardening.

PostgreSQL is the target runtime. SQLite is supported so the project runs and
tests without Docker. On PostgreSQL we install the database-level guarantees the
design document calls for: append-only ledger/audit tables and a deferred
balanced-transaction constraint trigger.
"""

from __future__ import annotations

import os
from typing import Iterator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import DATABASE_URL, DB_RLS_CONTEXT


def _engine_kwargs(url: str) -> dict:
    if url.startswith("sqlite"):
        args: dict = {"connect_args": {"check_same_thread": False}}
        if ":memory:" in url:
            args["poolclass"] = StaticPool
        return args
    return {"pool_pre_ping": True, "pool_size": int(os.getenv("DB_POOL_SIZE", "10")), "max_overflow": 20}


engine = create_engine(DATABASE_URL, **_engine_kwargs(DATABASE_URL))
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


if DATABASE_URL.startswith("sqlite"):

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _record) -> None:  # pragma: no cover - driver hook
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()


class Base(DeclarativeBase):
    pass


# Applied only on PostgreSQL. Idempotent.
POSTGRES_HARDENING_SQL = """
CREATE OR REPLACE FUNCTION dbi_reject_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'append-only table % rejects %', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_ledger_entries_append_only ON ledger_entries;
CREATE TRIGGER trg_ledger_entries_append_only
    BEFORE UPDATE OR DELETE ON ledger_entries
    FOR EACH ROW EXECUTE FUNCTION dbi_reject_mutation();

DROP TRIGGER IF EXISTS trg_audit_log_append_only ON audit_log;
CREATE TRIGGER trg_audit_log_append_only
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION dbi_reject_mutation();

CREATE OR REPLACE FUNCTION dbi_check_balanced() RETURNS trigger AS $$
DECLARE
    debit_total NUMERIC;
    credit_total NUMERIC;
BEGIN
    SELECT COALESCE(SUM(amount_paise) FILTER (WHERE direction = 'D'), 0),
           COALESCE(SUM(amount_paise) FILTER (WHERE direction = 'C'), 0)
      INTO debit_total, credit_total
      FROM ledger_entries
     WHERE transaction_id = NEW.transaction_id;

    IF debit_total <> credit_total THEN
        RAISE EXCEPTION 'unbalanced transaction % (debits=%, credits=%)',
            NEW.transaction_id, debit_total, credit_total;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_ledger_balanced ON ledger_entries;
CREATE CONSTRAINT TRIGGER trg_ledger_balanced
    AFTER INSERT ON ledger_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION dbi_check_balanced();
"""


def init_db() -> None:
    """Create tables and apply the Postgres-specific guarantees.

    In production, prefer migrations and set AUTO_CREATE_DB=0.
    """
    from app.config import AUTO_CREATE_DB
    import app.models  # noqa: F401  (register all mappers before create_all)

    if AUTO_CREATE_DB:
        Base.metadata.create_all(bind=engine)
    if engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            # psycopg2 treats "%" as a bind placeholder; the PL/pgSQL RAISE
            # messages contain literal "%" tokens, so escape them here.
            connection.exec_driver_sql(POSTGRES_HARDENING_SQL.replace("%", "%%"))


def _rls_sql() -> str:
    return (
        "SELECT set_config('app.user_id', :user_id, true), "
        "set_config('app.role', :role, true), "
        "set_config('app.branch_id', :branch_id, true)"
    )


def _rls_enabled(session: Session) -> bool:
    return bool(
        DB_RLS_CONTEXT
        and session.bind is not None
        and session.bind.dialect.name == "postgresql"
    )


@event.listens_for(Session, "after_begin")
def _apply_rls_on_transaction_begin(session: Session, _transaction, connection) -> None:
    """Re-apply the request identity whenever a new transaction starts.

    Endpoints may commit mid-request (for example the outbox dispatcher); a
    transaction-local set_config would otherwise be lost and later writes would
    run without an identity.
    """
    values = session.info.get("rls_context")
    if not values or not DB_RLS_CONTEXT or connection.dialect.name != "postgresql":
        return
    connection.execute(text(_rls_sql()), values)


def apply_rls_context(session: Session, *, user_id: str | None, role: str | None, branch_id: str | None) -> None:
    """Set per-request PostgreSQL RLS context variables.

    No-op unless DB_RLS_CONTEXT is enabled and the DB is PostgreSQL. Values are
    transaction-local and re-applied automatically on later transactions.
    """
    if not _rls_enabled(session):
        return
    values = {"user_id": user_id or "", "role": role or "", "branch_id": branch_id or ""}
    session.info["rls_context"] = values
    if session.in_transaction():
        session.execute(text(_rls_sql()), values)


def get_db() -> Iterator[Session]:
    session = SessionLocal()
    # Anonymous/unauthenticated requests run as a low-privilege service identity.
    # get_current_user replaces this with the authenticated identity.
    apply_rls_context(session, user_id=None, role="service", branch_id=None)
    try:
        yield session
    finally:
        session.close()
