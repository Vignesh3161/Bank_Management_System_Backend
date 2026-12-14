"""Compliance views: high-risk transactions and AML-style signals."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_roles
from app.models import Account, FraudScore, LedgerTransaction, User

router = APIRouter(prefix="/compliance", tags=["compliance"])


@router.get("/high-risk")
def high_risk(
    min_score: int = Query(default=50, ge=0, le=100),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("manager", "compliance", "auditor")),
) -> list[dict]:
    query = (
        select(FraudScore, LedgerTransaction)
        .join(LedgerTransaction, FraudScore.transaction_id == LedgerTransaction.id)
        .where(FraudScore.score >= min_score)
    )
    if user.role == "manager":
        if not user.branch_id:
            return []
        branch_accounts = select(Account.id).where(
            Account.branch_id == user.branch_id, Account.is_internal.is_(False)
        )
        query = query.where(
            or_(
                LedgerTransaction.source_account_id.in_(branch_accounts),
                LedgerTransaction.destination_account_id.in_(branch_accounts),
            )
        )
    rows = db.execute(
        query.order_by(FraudScore.score.desc(), FraudScore.created_at.desc()).limit(limit)
    ).all()
    return [
        {
            "transaction_id": score.transaction_id,
            "score": score.score,
            "action": score.action,
            "model_version": score.model_version,
            "top_factors": score.top_factors,
            "features": score.features,
            "amount_paise": txn.amount_paise,
            "status": txn.status,
            "narration": txn.narration,
            "created_at": score.created_at,
        }
        for score, txn in rows
    ]
