"""Semantic search endpoint for audit and transactions."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_roles
from app.errors import Forbidden
from app.models import Account, LedgerTransaction, User
from app.services.semantic import backfill_missing, model_label, semantic_search

router = APIRouter(prefix="/search", tags=["search"])

ALLOWED_TYPES: dict[str, set[str]] = {
    "customer": {"transaction"},
    "teller": {"transaction"},
    "manager": {"audit", "transaction"},
    "compliance": {"audit", "transaction"},
    "auditor": {"audit", "transaction"},
    # Admin manages users/roles; customer transaction text stays out of scope.
    "admin": {"audit"},
}


def _visible_transaction_ids(db: Session, user: User) -> set[str] | None:
    """Return allowed transaction IDs in O(1) SQL queries, or None if unrestricted."""
    if user.role in {"compliance", "auditor"}:
        return None
    if user.role in {"teller", "manager"}:
        if not user.branch_id:
            return None
        acct_ids = set(
            db.scalars(select(Account.id).where(Account.branch_id == user.branch_id)).all()
        )
        if not acct_ids:
            return set()
        return set(
            db.scalars(
                select(LedgerTransaction.id).where(
                    or_(
                        LedgerTransaction.source_account_id.in_(acct_ids),
                        LedgerTransaction.destination_account_id.in_(acct_ids),
                    )
                )
            ).all()
        )
    acct_ids = set(db.scalars(select(Account.id).where(Account.user_id == user.id)).all())
    if acct_ids:
        cond = or_(
            LedgerTransaction.initiated_by == user.id,
            LedgerTransaction.source_account_id.in_(acct_ids),
            LedgerTransaction.destination_account_id.in_(acct_ids),
        )
    else:
        cond = LedgerTransaction.initiated_by == user.id
    return set(db.scalars(select(LedgerTransaction.id).where(cond)).all())


@router.get("")
def search(
    q: str = Query(min_length=2, max_length=240),
    limit: int = Query(default=8, ge=1, le=25),
    types: str = Query(default="auto"),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("customer", "teller", "manager", "compliance", "auditor", "admin")),
) -> dict:
    # Only embed un-indexed rows rather than rescanning existing records.
    backfill_missing(db, limit=300)

    allowed = ALLOWED_TYPES[user.role]
    requested = {part.strip() for part in types.split(",") if part.strip() and part.strip() != "auto"}
    if requested and not requested.issubset(allowed):
        raise Forbidden("You cannot search those sources")
    source_types = requested or allowed

    visible_txns = (
        _visible_transaction_ids(db, user) if "transaction" in source_types else None
    )
    results = semantic_search(
        db,
        query=q,
        source_types=source_types,
        limit=limit,
        visible_transaction_ids=visible_txns,
    )

    return {
        "query": q,
        "model": model_label(),
        "results": results,
    }
