"""Account visibility rules (application layer; Postgres RLS is provided separately)."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Account, User
from app.services.ledger import account_balance, available_balance


def account_payload(db: Session, account: Account) -> dict:
    return {
        "id": account.id,
        "number": account.number,
        "holder_name": account.holder_name,
        "account_type": account.account_type,
        "currency": account.currency,
        "status": account.status,
        "kyc_tier": account.kyc_tier,
        "branch_id": account.branch_id,
        "balance_paise": account_balance(db, account.id),
        "available_paise": available_balance(db, account.id),
    }


def visible_accounts(db: Session, user: User) -> list[Account]:
    query = select(Account).where(Account.is_internal.is_(False))
    if user.role == "customer":
        query = query.where(Account.user_id == user.id)
    elif user.role in {"teller", "manager"}:
        # A branchless staff member must not fall through to an unfiltered list.
        if not user.branch_id:
            return []
        query = query.where(Account.branch_id == user.branch_id)
    elif user.role == "admin":
        return []
    return list(db.scalars(query.order_by(Account.number)).all())


def can_view_account(user: User, account: Account) -> bool:
    if account.is_internal:
        return False
    if user.role == "customer":
        return account.user_id == user.id
    if user.role in {"teller", "manager"} and user.branch_id:
        return account.branch_id == user.branch_id
    return user.role in {"compliance", "auditor"}
