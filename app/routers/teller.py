"""Teller cash desk."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_roles
from app.models import Account, User
from app.schemas import AccountOut, TellerCashIn, TransferOut
from app.services.accounts import account_payload, can_view_account
from app.services.ledger import teller_cash

router = APIRouter(prefix="/teller", tags=["teller"])


@router.get("/customers/search", response_model=list[AccountOut])
def search_customers(
    q: str = Query(min_length=2, max_length=80),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("teller", "manager")),
) -> list[dict]:
    pattern = f"%{q.lower()}%"
    query = select(Account).where(
        Account.is_internal.is_(False),
        or_(Account.number.like(pattern), Account.holder_name.ilike(pattern)),
    )
    if user.role in {"teller", "manager"} and user.branch_id:
        query = query.where(Account.branch_id == user.branch_id)
    accounts = db.scalars(query.order_by(Account.number).limit(25)).all()
    return [account_payload(db, account) for account in accounts if can_view_account(user, account)]


def _cash(
    action: str,
    body: TellerCashIn,
    idempotency_key: str,
    db: Session,
    user: User,
) -> TransferOut:
    result = teller_cash(
        db,
        teller=user,
        account_number=body.account_number,
        amount_paise=body.amount_paise,
        narration=body.narration,
        action=action,
        idempotency_key=idempotency_key,
    )
    return TransferOut(
        transaction_id=result.transaction_id,
        status=result.status,
        approval_id=result.approval_id,
        message=result.message,
    )


@router.post("/deposit", response_model=TransferOut, status_code=201)
def deposit(
    body: TellerCashIn,
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=8, max_length=100),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("teller")),
) -> TransferOut:
    return _cash("deposit", body, idempotency_key, db, user)


@router.post("/withdraw", response_model=TransferOut, status_code=201)
def withdraw(
    body: TellerCashIn,
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=8, max_length=100),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("teller")),
) -> TransferOut:
    return _cash("withdraw", body, idempotency_key, db, user)
