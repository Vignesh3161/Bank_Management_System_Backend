"""End-of-day reconciliation: trial balance, exceptions and snapshots."""

from __future__ import annotations

from datetime import UTC, date, datetime

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import (
    Account,
    Approval,
    EodRun,
    FraudScore,
    Hold,
    LedgerEntry,
    LedgerTransaction,
    User,
)
from app.services.outbox import enqueue_event


def _balance_expression():
    return func.coalesce(
        func.sum(
            case(
                (LedgerEntry.direction == "C", LedgerEntry.amount_paise),
                else_=-LedgerEntry.amount_paise,
            )
        ),
        0,
    )


def compute_reconciliation(db: Session, business_date: date | None = None) -> dict:
    """Build a point-in-time reconciliation snapshot (does not persist)."""
    checked_at = datetime.now(UTC)
    business_date = business_date or checked_at.date()

    debit_total, credit_total, entry_count = db.execute(
        select(
            func.coalesce(
                func.sum(case((LedgerEntry.direction == "D", LedgerEntry.amount_paise), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(case((LedgerEntry.direction == "C", LedgerEntry.amount_paise), else_=0)),
                0,
            ),
            func.count(LedgerEntry.id),
        )
    ).one()
    debit_total, credit_total, entry_count = int(debit_total), int(credit_total), int(entry_count)
    difference = debit_total - credit_total

    balance = _balance_expression()
    account_rows = db.execute(
        select(
            Account.id,
            Account.number,
            Account.holder_name,
            Account.status,
            Account.is_internal,
            balance.label("balance_paise"),
        )
        .outerjoin(LedgerEntry, LedgerEntry.account_id == Account.id)
        .group_by(Account.id, Account.number, Account.holder_name, Account.status, Account.is_internal)
    ).all()

    # Internal settlement/contra accounts legitimately carry negative balances
    # (they are the mirror of customer deposits). Only customer-facing negative
    # balances are exceptions.
    negative_accounts = [
        {
            "account_id": row.id,
            "number": row.number,
            "holder_name": row.holder_name,
            "status": row.status,
            "balance_paise": int(row.balance_paise or 0),
        }
        for row in account_rows
        if not row.is_internal and int(row.balance_paise or 0) < 0
    ]
    customer_total = sum(
        int(row.balance_paise or 0) for row in account_rows if not row.is_internal
    )
    internal_total = sum(
        int(row.balance_paise or 0) for row in account_rows if row.is_internal
    )

    unbalanced = db.execute(
        select(
            LedgerTransaction.id,
            func.coalesce(
                func.sum(case((LedgerEntry.direction == "D", LedgerEntry.amount_paise), else_=0)),
                0,
            ).label("debits"),
            func.coalesce(
                func.sum(case((LedgerEntry.direction == "C", LedgerEntry.amount_paise), else_=0)),
                0,
            ).label("credits"),
        )
        .join(LedgerEntry, LedgerEntry.transaction_id == LedgerTransaction.id)
        .group_by(LedgerTransaction.id)
        .having(
            func.coalesce(
                func.sum(case((LedgerEntry.direction == "D", LedgerEntry.amount_paise), else_=0)),
                0,
            )
            != func.coalesce(
                func.sum(case((LedgerEntry.direction == "C", LedgerEntry.amount_paise), else_=0)),
                0,
            )
        )
    ).all()

    status_counts = dict(
        db.execute(
            select(LedgerTransaction.status, func.count(LedgerTransaction.id)).group_by(
                LedgerTransaction.status
            )
        ).all()
    )
    pending_holds, held_amount = db.execute(
        select(func.count(Hold.id), func.coalesce(func.sum(Hold.amount_paise), 0)).where(
            Hold.status == "active"
        )
    ).one()
    pending_approvals = db.scalar(
        select(func.count(Approval.id)).where(Approval.status == "pending")
    ) or 0
    reversal_count = db.scalar(
        select(func.count(LedgerTransaction.id)).where(LedgerTransaction.kind == "reversal")
    ) or 0
    fraud_count = db.scalar(select(func.count(FraudScore.id))) or 0

    exceptions = {
        "unbalanced_transactions": [
            {
                "transaction_id": row.id,
                "debits": int(row.debits),
                "credits": int(row.credits),
                "difference": int(row.debits) - int(row.credits),
            }
            for row in unbalanced
        ],
        "negative_accounts": negative_accounts[:20],
    }
    ok = difference == 0 and not unbalanced and not negative_accounts

    return {
        "business_date": business_date,
        "status": "balanced" if ok else "exception",
        "checked_at": checked_at,
        "details": {
            "checked_at": checked_at.isoformat(),
            "trial_balance": {
                "debits_paise": debit_total,
                "credits_paise": credit_total,
                "difference_paise": difference,
                "entry_count": entry_count,
            },
            "balances": {
                "customer_total_paise": customer_total,
                "internal_total_paise": internal_total,
                "net_paise": customer_total + internal_total,
            },
            "transactions": {
                "status_counts": {key: int(value) for key, value in status_counts.items()},
                "reversals": int(reversal_count),
            },
            "pending": {
                "holds": int(pending_holds or 0),
                "held_amount_paise": int(held_amount or 0),
                "approvals": int(pending_approvals),
            },
            "fraud_scores": int(fraud_count),
            "exceptions": exceptions,
            "exception_count": len(unbalanced) + len(negative_accounts),
        },
    }


def run_eod(db: Session, *, user: User, business_date: date | None = None) -> EodRun:
    snapshot = compute_reconciliation(db, business_date)
    run = EodRun(
        business_date=snapshot["business_date"],
        status=snapshot["status"],
        details=snapshot["details"],
        created_by=user.id,
    )
    db.add(run)
    db.flush()
    append_audit(
        db,
        action="ops.eod_reconciliation",
        entity_type="eod_run",
        entity_id=run.id,
        details={
            "business_date": run.business_date.isoformat(),
            "status": run.status,
            "exception_count": snapshot["details"]["exception_count"],
        },
        actor=user,
    )
    enqueue_event(
        db,
        topic="ops.eod_completed",
        aggregate_type="eod_run",
        aggregate_id=run.id,
        payload={
            "eod_run_id": run.id,
            "business_date": run.business_date.isoformat(),
            "status": run.status,
            "exception_count": snapshot["details"]["exception_count"],
        },
    )
    db.commit()
    return run


def list_eod_runs(db: Session, *, limit: int = 20) -> list[EodRun]:
    return list(
        db.scalars(select(EodRun).order_by(EodRun.created_at.desc()).limit(limit)).all()
    )
