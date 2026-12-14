"""Transfer endpoints: create, OTP step-up and lookup."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, require_roles
from app.errors import Forbidden, NotFound
from app.models import FraudScore, LedgerTransaction, User
from app.schemas import OtpIn, ReversalIn, TransferIn, TransferOut
from app.services.ledger import confirm_otp, create_transfer, reverse_transaction

router = APIRouter(prefix="/transfers", tags=["transfers"])


def _transfer_out(db: Session, txn: LedgerTransaction, result=None) -> TransferOut:
    fraud = db.scalar(select(FraudScore).where(FraudScore.transaction_id == txn.id))
    reversal_id = db.scalar(
        select(LedgerTransaction.id).where(LedgerTransaction.reversal_of_id == txn.id)
    )
    return TransferOut(
        transaction_id=txn.id,
        status=txn.status,
        risk_score=txn.risk_score,
        action=(result.action if result else (fraud.action if fraud else None)),
        top_factors=(result.top_factors if result else (fraud.top_factors if fraud else [])),
        requires_otp=txn.status == "pending_otp",
        approval_id=None,
        reversal_of_id=txn.reversal_of_id,
        reversal_transaction_id=reversal_id,
        message=(result.message if result else "Transfer status"),
    )


@router.post("", response_model=TransferOut, status_code=201)
def create(
    body: TransferIn,
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=8, max_length=100),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("customer")),
) -> TransferOut:
    result = create_transfer(
        db,
        user=user,
        source_account_id=body.source_account_id,
        destination_account_number=body.destination_account_number,
        amount_paise=body.amount_paise,
        narration=body.narration,
        idempotency_key=idempotency_key,
    )
    txn = db.get(LedgerTransaction, result.transaction_id)
    assert txn is not None
    return TransferOut(
        transaction_id=result.transaction_id,
        status=result.status,
        risk_score=result.risk_score,
        action=result.action,
        top_factors=result.top_factors,
        requires_otp=result.status == "pending_otp",
        approval_id=result.approval_id,
        message=result.message,
    )


@router.post("/{transaction_id}/confirm-otp", response_model=TransferOut)
def confirm(
    transaction_id: str,
    body: OtpIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("customer")),
) -> TransferOut:
    result = confirm_otp(db, user=user, transaction_id=transaction_id, code=body.code)
    return TransferOut(
        transaction_id=result.transaction_id,
        status=result.status,
        risk_score=result.risk_score,
        action=result.action,
        top_factors=result.top_factors,
        requires_otp=False,
        approval_id=result.approval_id,
        message=result.message,
    )


@router.get("/{transaction_id}", response_model=TransferOut)
def get_transfer(
    transaction_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> TransferOut:
    txn = db.get(LedgerTransaction, transaction_id)
    if txn is None:
        raise NotFound("Transfer not found")
    if user.role == "customer" and txn.initiated_by != user.id:
        raise Forbidden("This transfer belongs to another user")
    return _transfer_out(db, txn)

@router.post("/{transaction_id}/reverse", response_model=TransferOut)
def reverse(
    transaction_id: str,
    body: ReversalIn,
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=8, max_length=100),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("manager", "compliance", "admin")),
) -> TransferOut:
    result = reverse_transaction(
        db,
        user=user,
        transaction_id=transaction_id,
        reason=body.reason,
        idempotency_key=idempotency_key,
    )
    txn = db.get(LedgerTransaction, result.transaction_id)
    assert txn is not None
    return _transfer_out(db, txn, result)
