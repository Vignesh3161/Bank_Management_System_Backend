"""baseline schema

Revision ID: 0001_baseline
Revises: 
Create Date: 2026-03-17
"""
from __future__ import annotations

from alembic import op

# revision identifiers, used by Alembic.
revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Uses SQLAlchemy metadata for cross-db baseline (SQLite/PostgreSQL).
    from app.db import Base
    import app.models  # noqa: F401

    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)

    # Apply PostgreSQL hardening (append-only triggers / balanced-ledger trigger).
    if bind.dialect.name == "postgresql":
        from app.db import POSTGRES_HARDENING_SQL
        op.execute(POSTGRES_HARDENING_SQL)


def downgrade() -> None:
    from app.db import Base
    import app.models  # noqa: F401

    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
