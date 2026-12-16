"""Deterministic, explainable fraud scoring.

Rules are evaluated first and always available (fail-safe). The interface is
deliberately model-agnostic: a trained XGBoost/IsolationForest service can be
dropped in behind `score_transfer` later, storing the same explanation shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import HOLD_SCORE, STEP_UP_SCORE
from app.models import Account, LedgerEntry, LedgerTransaction, Payee

MODEL_VERSION = "rules-v1"


@dataclass(frozen=True)
class FraudResult:
    score: int
    action: str
    features: dict
    top_factors: list[dict] = field(default_factory=list)


def _debit_history(db: Session, account_id: str, since: datetime) -> tuple[int, int]:
    row = db.execute(
        select(func.count(LedgerEntry.id), func.coalesce(func.sum(LedgerEntry.amount_paise), 0))
        .join(LedgerTransaction, LedgerEntry.transaction_id == LedgerTransaction.id)
        .where(
            LedgerEntry.account_id == account_id,
            LedgerEntry.direction == "D",
            LedgerEntry.created_at >= since,
            LedgerTransaction.status == "posted",
        )
    ).one()
    return int(row[0] or 0), int(row[1] or 0)


def score_transfer(
    db: Session,
    *,
    source: Account,
    amount_paise: int,
    destination_number: str,
    initiated_by: str | None,
    now: datetime | None = None,
) -> FraudResult:
    now = now or datetime.now(UTC)
    hour_ago = now - timedelta(hours=1)
    day_ago = now - timedelta(days=1)
    ninety_days = now - timedelta(days=90)

    count_1h, sum_1h = _debit_history(db, source.id, hour_ago)
    count_24h, sum_24h = _debit_history(db, source.id, day_ago)
    past_count, past_sum = _debit_history(db, source.id, ninety_days)
    avg_amount = int(past_sum / past_count) if past_count else 0

    payee = None
    if initiated_by:
        payee = db.scalar(
            select(Payee).where(Payee.user_id == initiated_by, Payee.account_number == destination_number)
        )
    is_new_payee = payee is None or (now - _as_utc(payee.created_at)) < timedelta(hours=24)

    factors: list[dict] = []
    score = 5

    def add(points: int, key: str, label: str, value: object) -> None:
        nonlocal score
        score += points
        factors.append({"key": key, "label": label, "weight": points, "value": value})

    if amount_paise >= 20_000_000:
        add(30, "large_amount", "Large transfer amount", amount_paise)
    elif amount_paise >= 5_000_000:
        add(15, "elevated_amount", "Elevated transfer amount", amount_paise)

    if avg_amount and amount_paise > avg_amount * 4:
        add(18, "amount_deviation", "Amount far above customer average", {
            "amount_paise": amount_paise, "average_paise": avg_amount,
        })

    if is_new_payee:
        add(20, "new_payee", "Destination is a new payee", destination_number)

    if count_1h >= 3:
        add(20, "velocity_1h", "High transfer velocity in the last hour", count_1h)
    elif count_1h >= 2:
        add(10, "velocity_1h", "Elevated transfer velocity in the last hour", count_1h)

    if sum_24h + amount_paise > 50_000_000:
        add(15, "velocity_24h", "High 24h transfer volume", sum_24h + amount_paise)

    if now.hour >= 22 or now.hour < 6:
        add(15, "night_time", "Unusual night-time transfer", now.isoformat())

    if amount_paise % 100_000 == 0:
        add(5, "round_amount", "Round amount", amount_paise)

    if source.status != "active":
        add(25, "account_status", "Source account is not active", source.status)

    score = max(0, min(100, score))
    if score >= HOLD_SCORE:
        action = "hold"
    elif score >= STEP_UP_SCORE:
        action = "step_up"
    else:
        action = "allow"

    factors.sort(key=lambda item: item["weight"], reverse=True)
    return FraudResult(
        score=score,
        action=action,
        features={
            "amount_paise": amount_paise,
            "avg_amount_paise": avg_amount,
            "count_1h": count_1h,
            "sum_1h_paise": sum_1h,
            "count_24h": count_24h,
            "sum_24h_paise": sum_24h,
            "is_new_payee": is_new_payee,
            "hour": now.hour,
            "round_amount": amount_paise % 100_000 == 0,
            "model_version": MODEL_VERSION,
        },
        top_factors=factors[:5],
    )


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)
