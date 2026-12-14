"""enterprise auth + ops tables/columns

Revision ID: 0002_enterprise_auth_ops
Revises: 0001_baseline
Create Date: 2026-03-17
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_enterprise_auth_ops"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def _has_column(inspector, table: str, column: str) -> bool:
    return any(col["name"] == column for col in inspector.get_columns(table))


def _has_table(inspector, table: str) -> bool:
    return table in inspector.get_table_names()


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    if _has_table(insp, "users") and not _has_column(insp, "users", "mfa_secret"):
        op.add_column("users", sa.Column("mfa_secret", sa.String(length=64), nullable=True))

    if not _has_table(insp, "password_reset_tokens"):
        op.create_table(
            "password_reset_tokens",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
            sa.Column("token_hash", sa.String(length=64), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("token_hash", name="uq_password_reset_token_hash"),
        )

    if not _has_table(insp, "outbox_events"):
        op.create_table(
            "outbox_events",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("topic", sa.String(length=80), nullable=False, index=True),
            sa.Column("aggregate_type", sa.String(length=40), nullable=False),
            sa.Column("aggregate_id", sa.String(length=36), nullable=True),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False, index=True),
            sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("last_error", sa.String(length=500), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("available_at", sa.DateTime(timezone=True), nullable=False, index=True),
            sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        )

    if not _has_table(insp, "audit_anchors"):
        op.create_table(
            "audit_anchors",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("head_hash", sa.String(length=64), nullable=False, index=True),
            sa.Column("record_count", sa.Integer(), nullable=False),
            sa.Column("note", sa.String(length=240), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("created_by", sa.String(length=36), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    for table in ("audit_anchors", "outbox_events", "password_reset_tokens"):
        if _has_table(insp, table):
            op.drop_table(table)
            insp = sa.inspect(bind)
    if _has_table(insp, "users") and _has_column(insp, "users", "mfa_secret"):
        # SQLite can't drop columns portably; leave in place.
        if bind.dialect.name != "sqlite":
            op.drop_column("users", "mfa_secret")
