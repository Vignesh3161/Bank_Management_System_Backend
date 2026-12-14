"""Maker-checker approval queue for managers."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_roles
from app.models import Account, Approval, FraudScore, LedgerTransaction, User
from app.schemas import ApprovalDecisionIn, ApprovalOut
from app.services.ledger import decide_approval

router = APIRouter(prefix="/approvals", tags=["approvals"])


def _to_out(db: Session, approval: Approval) -> ApprovalOut:
    txn = db.get(LedgerTransaction, approval.transaction_id)
    fraud = db.scalar(select(FraudScore).where(FraudScore.transaction_id == approval.transaction_id))
    requester = db.get(User, approval.requested_by)
    return ApprovalOut(
        id=approval.id,
        transaction_id=approval.transaction_id,
        requested_by=approval.requested_by,
        requested_by_name=requester.full_name if requester else None,
        approver_id=approval.approver_id,
        status=approval.status,
        reason=approval.reason,
        amount_paise=txn.amount_paise if txn else 0,
        narration=txn.narration if txn else "",
        source_account_id=txn.source_account_id if txn else None,
        destination_account_id=txn.destination_account_id if txn else None,
        risk_score=txn.risk_score if txn else None,
        top_factors=fraud.top_factors if fraud else [],
        created_at=approval.created_at,
        decided_at=approval.decided_at,
    )


@router.get("", response_model=list[ApprovalOut])
def list_approvals(
    status: str = Query(default="pending"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("manager", "compliance", "auditor")),
) -> list[ApprovalOut]:
    query = select(Approval)
    if user.role == "manager":
        if not user.branch_id:
            return []
        branch_accounts = select(Account.id).where(
            Account.branch_id == user.branch_id, Account.is_internal.is_(False)
        )
        query = query.join(
            LedgerTransaction, Approval.transaction_id == LedgerTransaction.id
        ).where(
            or_(
                LedgerTransaction.source_account_id.in_(branch_accounts),
                LedgerTransaction.destination_account_id.in_(branch_accounts),
            )
        )
    if status != "all":
        query = query.where(Approval.status == status)
    query = query.order_by(Approval.created_at.desc()).limit(limit)
    return [_to_out(db, approval) for approval in db.scalars(query).all()]


@router.post("/{approval_id}/decision", response_model=ApprovalOut)
def decide(
    approval_id: str,
    body: ApprovalDecisionIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("manager")),
) -> ApprovalOut:
    approval = decide_approval(
        db,
        approver=user,
        approval_id=approval_id,
        decision=body.decision,
        reason=body.reason,
    )
    return _to_out(db, approval)
