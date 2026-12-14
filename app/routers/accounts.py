"""Account, transaction and statement endpoints with role-scoped access."""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.db import get_db
from app.deps import get_current_user, require_roles
from app.errors import Conflict, Forbidden, NotFound, ValidationError
from app.models import Account, LedgerEntry, LedgerTransaction, User
from app.schemas import AccountOut, AccountStatusIn, StatementRow, TransactionOut
from app.services.accounts import account_payload, can_view_account, visible_accounts
from app.services.insights import quick_category
from app.services.ledger import account_balance, active_hold_total

router = APIRouter(prefix="/accounts", tags=["accounts"])


def _csv_cell(value: object) -> str:
    """Neutralise spreadsheet formula injection while keeping the value readable."""
    text = "" if value is None else str(value)
    if text.lstrip()[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return f"'{text}"
    return text


def _get_visible_account(db: Session, user: User, account_id: str) -> Account:
    account = db.get(Account, account_id)
    if account is None or not can_view_account(user, account):
        raise NotFound("Account not found")
    return account


@router.get("", response_model=list[AccountOut])
def list_accounts(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    return [account_payload(db, account) for account in visible_accounts(db, user)]


@router.get("/{account_id}", response_model=AccountOut)
def get_account(
    account_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    account = _get_visible_account(db, user, account_id)
    return account_payload(db, account)


@router.get("/{account_id}/transactions", response_model=list[TransactionOut])
def list_transactions(
    account_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    account = _get_visible_account(db, user, account_id)
    rows = db.execute(
        select(LedgerEntry, LedgerTransaction)
        .join(LedgerTransaction, LedgerEntry.transaction_id == LedgerTransaction.id)
        .where(LedgerEntry.account_id == account.id)
        .order_by(LedgerEntry.created_at.desc(), LedgerEntry.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return [
        {
            "id": entry.id,
            "kind": transaction.kind,
            "status": transaction.status,
            "narration": transaction.narration,
            "amount_paise": entry.amount_paise,
            "direction": entry.direction,
            "risk_score": transaction.risk_score,
            "category": quick_category(transaction.narration, transaction.kind, entry.direction),
            "created_at": entry.created_at,
        }
        for entry, transaction in rows
    ]


def _statement_data(
    db: Session,
    account: Account,
    start: datetime,
    end: datetime,
) -> list[dict]:
    prior = db.scalar(
        select(
            func.coalesce(
                func.sum(
                    case(
                        (LedgerEntry.direction == "C", LedgerEntry.amount_paise),
                        else_=-LedgerEntry.amount_paise,
                    )
                ),
                0,
            )
        ).where(LedgerEntry.account_id == account.id, LedgerEntry.created_at < start)
    )
    running = int(prior or 0)

    rows = db.execute(
        select(LedgerEntry, LedgerTransaction)
        .join(LedgerTransaction, LedgerEntry.transaction_id == LedgerTransaction.id)
        .where(
            LedgerEntry.account_id == account.id,
            LedgerEntry.created_at >= start,
            LedgerEntry.created_at <= end,
        )
        .order_by(LedgerEntry.created_at.asc(), LedgerEntry.id.asc())
    ).all()

    result: list[dict] = []
    for entry, transaction in rows:
        running += entry.amount_paise if entry.direction == "C" else -entry.amount_paise
        result.append(
            {
                "id": entry.id,
                "kind": transaction.kind,
                "status": transaction.status,
                "narration": transaction.narration,
                "amount_paise": entry.amount_paise,
                "direction": entry.direction,
                "risk_score": transaction.risk_score,
                "category": quick_category(transaction.narration, transaction.kind, entry.direction),
                "created_at": entry.created_at,
                "running_balance_paise": running,
            }
        )
    return result


@router.get("/{account_id}/statement", response_model=list[StatementRow])
def statement(
    account_id: str,
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    account = _get_visible_account(db, user, account_id)
    start = start or datetime.now(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    end = end or datetime.now(UTC)
    result = _statement_data(db, account, start, end)

    append_audit(
        db,
        action="account.statement_viewed",
        entity_type="account",
        entity_id=account.id,
        details={"rows": len(result), "start": start.isoformat(), "end": end.isoformat()},
        actor=user,
    )
    db.commit()
    return result


@router.get("/{account_id}/statement.csv")
def statement_csv(
    account_id: str,
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    account = _get_visible_account(db, user, account_id)
    start = start or datetime.now(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    end = end or datetime.now(UTC)
    rows = _statement_data(db, account, start, end)

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "date",
            "narration",
            "kind",
            "status",
            "direction",
            "amount_inr",
            "running_balance_inr",
            "category",
            "risk_score",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                _csv_cell(row["created_at"].isoformat()),
                _csv_cell(row["narration"]),
                _csv_cell(row["kind"]),
                _csv_cell(row["status"]),
                "credit" if row["direction"] == "C" else "debit",
                f"{row['amount_paise'] / 100:.2f}",
                f"{row['running_balance_paise'] / 100:.2f}",
                _csv_cell(row["category"]),
                "" if row["risk_score"] is None else row["risk_score"],
            ]
        )

    append_audit(
        db,
        action="account.statement_exported",
        entity_type="account",
        entity_id=account.id,
        details={"rows": len(rows), "start": start.isoformat(), "end": end.isoformat(), "format": "csv"},
        actor=user,
    )
    db.commit()
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="statement-{account.number}.csv"',
            "Cache-Control": "no-store",
        },
    )


_ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "active": {"frozen", "dormant", "closed"},
    "frozen": {"active", "dormant", "closed"},
    "dormant": {"active", "frozen", "closed"},
    "closed": set(),
}


@router.patch("/{account_id}/status", response_model=AccountOut)
def update_account_status(
    account_id: str,
    body: AccountStatusIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("manager", "compliance")),
) -> dict:
    account = _get_visible_account(db, user, account_id)
    previous = account.status
    if previous == body.status:
        return account_payload(db, account)

    if body.status not in _ALLOWED_TRANSITIONS.get(previous, set()):
        raise Conflict(f"Cannot move an account from {previous} to {body.status}")

    balance_before = account_balance(db, account.id)
    if body.status == "closed":
        if account.is_internal:
            raise Conflict("Internal accounts cannot be closed")
        if balance_before != 0:
            raise ValidationError("Account balance must be zero before closing the account")
        if active_hold_total(db, account.id) != 0:
            raise Conflict("Release active holds before closing the account")
        pending = db.scalar(
            select(func.count(LedgerTransaction.id)).where(
                LedgerTransaction.status.in_(["pending_otp", "pending_approval"]),
                (
                    (LedgerTransaction.source_account_id == account.id)
                    | (LedgerTransaction.destination_account_id == account.id)
                ),
            )
        )
        if int(pending or 0) > 0:
            raise Conflict("Resolve pending transactions before closing the account")

    account.status = body.status
    append_audit(
        db,
        action="account.status_changed",
        entity_type="account",
        entity_id=account.id,
        details={
            "from": previous,
            "to": body.status,
            "number": account.number,
            "balance_paise": balance_before,
        },
        actor=user,
    )
    db.commit()
    return account_payload(db, account)
