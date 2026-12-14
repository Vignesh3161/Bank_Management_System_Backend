"""Ledger account (chart of accounts) and journal entry service."""

from __future__ import annotations

from datetime import UTC, date, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import append_audit
from app.errors import NotFound, ValidationError
from app.models import JournalEntry, JournalLine, LedgerAccount, User, new_id
from app.schemas import JournalEntryOut, LedgerAccountOut, JournalLineOut


def create_ledger_account(
    db: Session,
    *,
    ledger_code: str,
    ledger_name: str,
    account_type: str,
    currency: str = "INR",
    actor: User,
) -> LedgerAccount:
    """Create a new chart-of-accounts entry."""

    existing = db.scalar(
        select(LedgerAccount).where(LedgerAccount.ledger_code == ledger_code)
    )
    if existing:
        raise ValidationError(f"Ledger account code {ledger_code} already exists")

    account = LedgerAccount(
        id=new_id(),
        ledger_code=ledger_code,
        ledger_name=ledger_name,
        account_type=account_type,
        currency=currency,
        status="active",
        created_at=datetime.now(UTC),
    )
    db.add(account)

    append_audit(
        db,
        action="ledger_account.created",
        entity_type="ledger_account",
        entity_id=account.id,
        details={
            "ledger_code": ledger_code,
            "ledger_name": ledger_name,
            "account_type": account_type,
        },
        actor=actor,
    )

    db.commit()
    db.refresh(account)
    return account


def list_ledger_accounts(db: Session) -> list[LedgerAccount]:
    """List all ledger accounts."""
    return list(db.scalars(select(LedgerAccount)))


def post_journal_entry(
    db: Session,
    *,
    transaction_id: str,
    journal_reference: str,
    posting_date: date,
    lines: list[dict],
    actor: User,
) -> JournalEntry:
    """Post a double-entry journal entry.

    lines: list of {"ledger_account_id": str, "debit_amount": int, "credit_amount": int}
    """

    total_debit = sum(int(l.get("debit_amount", 0)) for l in lines)
    total_credit = sum(int(l.get("credit_amount", 0)) for l in lines)

    if total_debit != total_credit:
        raise ValidationError(
            f"Journal entry not balanced: debits={total_debit}, credits={total_credit}"
        )

    entry = JournalEntry(
        id=new_id(),
        transaction_id=transaction_id,
        journal_reference=journal_reference,
        posting_date=posting_date,
        status="posted",
        created_at=datetime.now(UTC),
    )
    db.add(entry)
    db.flush()

    for line in lines:
        journal_line = JournalLine(
            id=new_id(),
            journal_entry_id=entry.id,
            ledger_account_id=line["ledger_account_id"],
            debit_amount=int(line.get("debit_amount", 0)),
            credit_amount=int(line.get("credit_amount", 0)),
            currency="INR",
        )
        db.add(journal_line)

    append_audit(
        db,
        action="journal_entry.posted",
        entity_type="journal_entry",
        entity_id=entry.id,
        details={
            "transaction_id": transaction_id,
            "journal_reference": journal_reference,
            "total_debit": total_debit,
            "total_credit": total_credit,
        },
        actor=actor,
    )

    db.commit()
    db.refresh(entry)
    return entry


def _serialize_journal_entry(
    entry: JournalEntry, line_rows: list[JournalLine]
) -> JournalEntryOut:
    return JournalEntryOut(
        id=entry.id,
        transaction_id=entry.transaction_id,
        journal_reference=entry.journal_reference,
        posting_date=entry.posting_date,
        status=entry.status,
        lines=[
            JournalLineOut(
                id=l.id,
                journal_entry_id=l.journal_entry_id,
                ledger_account_id=l.ledger_account_id,
                debit_amount=l.debit_amount,
                credit_amount=l.credit_amount,
                currency=l.currency,
            )
            for l in line_rows
        ],
        created_at=entry.created_at,
    )


def list_journal_entries(db: Session, *, limit: int = 50) -> list[JournalEntryOut]:
    """List recent journal entries with their debit/credit lines."""
    entries = list(
        db.scalars(
            select(JournalEntry).order_by(JournalEntry.created_at.desc()).limit(limit)
        ).all()
    )
    if not entries:
        return []
    entry_ids = [entry.id for entry in entries]
    lines = list(
        db.scalars(
            select(JournalLine).where(JournalLine.journal_entry_id.in_(entry_ids))
        ).all()
    )
    lines_by_entry: dict[str, list[JournalLine]] = {eid: [] for eid in entry_ids}
    for line in lines:
        lines_by_entry.setdefault(line.journal_entry_id, []).append(line)
    return [_serialize_journal_entry(entry, lines_by_entry.get(entry.id, [])) for entry in entries]


def get_journal_entry_with_lines(
    db: Session, *, entry_id: str
) -> JournalEntryOut | None:
    """Get a journal entry with its lines, serialized."""
    entry = db.get(JournalEntry, entry_id)
    if entry is None:
        return None

    line_rows = list(
        db.scalars(
            select(JournalLine).where(JournalLine.journal_entry_id == entry_id)
        ).all()
    )
    return _serialize_journal_entry(entry, line_rows)