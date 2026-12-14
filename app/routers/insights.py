"""AI-assisted, role-scoped spending insights (production-grade AI engine)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user
from app.errors import Forbidden, NotFound
from app.models import Account, User
from app.schemas import (
    InsightAskIn,
    InsightAskOut,
    InsightsOut,
    InsightStatusOut,
)
from app.services import gemini_ai
from app.services.accounts import can_view_account, visible_accounts
from app.services.insights import answer_insight_question, build_insights

router = APIRouter(prefix="/insights", tags=["insights"])


def _resolve_account_ids(db: Session, user: User, account_id: str | None) -> list[str]:
    if user.role == "admin":
        # Administrators manage identities, not customer spending. Keeping this
        # boundary explicit avoids turning admin into a financial-surveillance
        # role by accident.
        raise Forbidden("Financial insights are not available to administrators")

    if account_id:
        account = db.get(Account, account_id)
        if account is None or not can_view_account(user, account):
            raise NotFound("Account not found")
        return [account.id]
    return [account.id for account in visible_accounts(db, user)]


@router.get("/status", response_model=InsightStatusOut)
def insights_status(_: User = Depends(get_current_user)) -> dict:
    return gemini_ai.gemini_status()


@router.get("", response_model=InsightsOut)
def get_insights(
    account_id: str | None = Query(default=None),
    days: int = Query(default=30, ge=7, le=90),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    account_ids = _resolve_account_ids(db, user, account_id)
    return build_insights(db, account_ids=account_ids, days=days, viewer=user)


@router.post("/ask", response_model=InsightAskOut)
def ask_insights(
    body: InsightAskIn,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    account_ids = _resolve_account_ids(db, user, body.account_id)
    return answer_insight_question(
        db,
        account_ids=account_ids,
        days=body.days,
        question=body.question,
        history=[turn.model_dump() for turn in body.history],
        viewer=user,
    )
