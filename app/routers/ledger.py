"""Ledger (chart of accounts and journal entries) endpoints."""

from __future__ import annotations

from datetime import date
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, require_roles
from app.errors import NotFound
from app.models import User
from app.schemas import (
    JournalEntryOut,
    LedgerAccountOut,
)
from app.services.ledger_account import (
    create_ledger_account,
    get_journal_entry_with_lines,
    list_journal_entries,
    list_ledger_accounts,
    post_journal_entry,
)

router = APIRouter(prefix="/ledger", tags=["ledger"])


@router.post("/accounts", response_model=LedgerAccountOut, status_code=201)
def create_ledger_account_endpoint(
    ledger_code: str,
    ledger_name: str,
    account_type: str,
    currency: str = "INR",
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "finance_officer")),
) -> LedgerAccountOut:
    """Create a chart-of-accounts entry (admin/finance only)."""
    account = create_ledger_account(
        db,
        ledger_code=ledger_code,
        ledger_name=ledger_name,
        account_type=account_type,
        currency=currency,
        actor=user,
    )
    return LedgerAccountOut.model_validate(account)


@router.get("/accounts", response_model=list[LedgerAccountOut])
def list_ledger_accounts_endpoint(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[LedgerAccountOut]:
    """List all chart-of-accounts entries."""
    accounts = list_ledger_accounts(db)
    return [LedgerAccountOut.model_validate(a) for a in accounts]


@router.post("/journal", response_model=JournalEntryOut, status_code=201)
def post_journal_entry_endpoint(
    transaction_id: str,
    journal_reference: str,
    posting_date: date,
    lines: list[dict[str, Any]],
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "finance_officer")),
) -> JournalEntryOut:
    """Post a double-entry journal entry (admin/finance only)."""
    entry = post_journal_entry(
        db,
        transaction_id=transaction_id,
        journal_reference=journal_reference,
        posting_date=posting_date,
        lines=lines,
        actor=user,
    )
    return get_journal_entry_with_lines(db, entry_id=entry.id)


@router.get("/journal", response_model=list[JournalEntryOut])
def list_journal_entries_endpoint(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "auditor", "compliance", "finance_officer")),
) -> list[JournalEntryOut]:
    """List recent journal entries with their lines."""
    return list_journal_entries(db, limit=limit)


@router.get("/journal/{entry_id}", response_model=JournalEntryOut)
def get_journal_entry_endpoint(
    entry_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> JournalEntryOut:
    """Get a journal entry with lines."""
    entry = get_journal_entry_with_lines(db, entry_id=entry_id)
    if entry is None:
        raise NotFound("Journal entry not found")
    return entry