"""Interest calculation service."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import Account, InterestConfiguration, User, new_id


def compute_emi(principal: int, annual_rate: float, tenure_months: int) -> int:
    """Compute EMI using the reducing balance method.

    EMI = P * r * (1+r)^n / ((1+r)^n - 1)
    where r = annual_rate / 12 / 100, n = tenure_months
    All amounts in paise.
    """
    if principal <= 0 or tenure_months <= 0:
        return 0

    monthly_rate = annual_rate / 12 / 100
    if monthly_rate == 0:
        return principal // tenure_months

    factor = (1 + monthly_rate) ** tenure_months
    emi = principal * monthly_rate * factor / (factor - 1)
    return int(round(emi))


def compute_interest(
    principal: int, annual_rate: float, days: int
) -> int:
    """Compute simple interest for a given period.

    Interest = P * r * t / 100
    where t = days / 365
    """
    if principal <= 0 or days <= 0:
        return 0
    return int(round(principal * annual_rate * days / (100 * 365)))


def get_interest_config(
    db: Session, *, account_type: str
) -> InterestConfiguration | None:
    """Get active interest configuration for an account type."""
    return db.scalar(
        select(InterestConfiguration).where(
            InterestConfiguration.account_type == account_type,
            InterestConfiguration.is_active == True,  # noqa: E712
        )
    )


def post_interest(
    db: Session,
    *,
    account: Account,
    actor: User,
) -> dict:
    """Post interest to an account for the accrued period."""

    config = get_interest_config(db, account_type=account.account_type)
    if not config:
        return {"interest_paise": 0, "message": "No interest configuration"}

    # Calculate days since last interest posting (simplified: 30 days)
    days = 30
    interest_paise = compute_interest(
        # In production, use available balance
        0,  # placeholder - balance would come from ledger
        config.annual_rate,
        days,
    )

    if interest_paise > 0:
        append_audit(
            db,
            action="interest.posted",
            entity_type="account",
            entity_id=account.id,
            details={
                "account_number": account.number,
                "interest_paise": interest_paise,
                "annual_rate": config.annual_rate,
                "days": days,
            },
            actor=actor,
        )
        db.commit()

    return {
        "interest_paise": interest_paise,
        "annual_rate": config.annual_rate,
        "days": days,
        "message": "Interest posted" if interest_paise > 0 else "No interest accrued",
    }