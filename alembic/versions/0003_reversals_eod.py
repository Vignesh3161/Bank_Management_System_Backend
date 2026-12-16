"""transaction reversals + EOD runs

Revision ID: 0003_reversals_eod
Revises: 0002_enterprise_auth_ops
Create Date: 2026-03-18
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_reversals_eod"
down_revision = "0002_enterprise_auth_ops"
branch_labels = None
depends_on = None


def _has_column(inspector, table: str, column: str) -> bool:
    return any(col["name"] == column for col in inspector.get_columns(table))


def _has_table(inspector, table: str) -> bool:
    return table in inspector.get_table_names()


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    if not _has_column(insp, "ledger_transactions", "reversal_of_id"):
        op.add_column(
            "ledger_transactions",
            sa.Column("reversal_of_id", sa.String(length=36), nullable=True),
        )
        if bind.dialect.name != "sqlite":
            op.create_foreign_key(
                "fk_ledger_txn_reversal_of",
                "ledger_transactions",
                "ledger_transactions",
                ["reversal_of_id"],
                ["id"],
            )
    indexes = {idx["name"] for idx in sa.inspect(bind).get_indexes("ledger_transactions")}
    if "uq_ledger_txn_reversal_of" not in indexes:
        op.create_index(
            "uq_ledger_txn_reversal_of",
            "ledger_transactions",
            ["reversal_of_id"],
            unique=True,
        )

    insp = sa.inspect(bind)
    if not _has_table(insp, "eod_runs"):
        op.create_table(
            "eod_runs",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("business_date", sa.Date(), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False),
            sa.Column(
                "details",
                sa.JSON().with_variant(postgresql.JSONB, "postgresql"),
                nullable=False,
            ),
            sa.Column("created_by", sa.String(length=36), sa.ForeignKey("users.id"), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_eod_business_date", "eod_runs", ["business_date"])


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if _has_table(insp, "eod_runs"):
        op.drop_table("eod_runs")
    indexes = {idx["name"] for idx in sa.inspect(bind).get_indexes("ledger_transactions")}
    if "uq_ledger_txn_reversal_of" in indexes:
        op.drop_index("uq_ledger_txn_reversal_of", table_name="ledger_transactions")
    if _has_column(sa.inspect(bind), "ledger_transactions", "reversal_of_id"):
        if bind.dialect.name != "sqlite":
            op.drop_constraint("fk_ledger_txn_reversal_of", "ledger_transactions", type_="foreignkey")
            op.drop_column("ledger_transactions", "reversal_of_id")
