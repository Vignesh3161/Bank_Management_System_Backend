"""Double-entry ledger: transfers, holds, OTP step-up, approvals and cash desk.

Concurrency strategy:
- PostgreSQL: SELECT ... FOR UPDATE on both accounts, locked in id order.
- SQLite (local/tests): a process-wide lock serialises writes because SQLite
  ignores FOR UPDATE. PostgreSQL is the production target.
"""

from __future__ import annotations

import threading
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.config import (
    DAILY_LIMIT_PAISE,
    DEMO_OTP,
    DEMO_OTP_ENABLED,
    HIGH_VALUE_PAISE,
    PER_TXN_MAX_PAISE,
    TELLER_HIGH_VALUE_PAISE,
)
from app.errors import Conflict, Forbidden, NotFound, ValidationError
from app.fraud import MODEL_VERSION, score_transfer
from app.models import (
    Account,
    Approval,
    FraudScore,
    Hold,
    LedgerEntry,
    LedgerTransaction,
    User,
)
from app.services.outbox import enqueue_event
from app.services.semantic import index_transaction

_SQLITE_WRITE_LOCK = threading.RLock()


@dataclass
class LedgerResult:
    transaction_id: str
    status: str
    replay: bool = False
    risk_score: int | None = None
    action: str | None = None
    top_factors: list = field(default_factory=list)
    approval_id: str | None = None
    message: str = ""


def _write_guard(db: Session):
    if db.get_bind().dialect.name == "sqlite":
        return _SQLITE_WRITE_LOCK
    return nullcontext()


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _lock_accounts(db: Session, *account_ids: str) -> dict[str, Account]:
    """Lock account rows in ascending ID order to avoid A→B / B→A deadlocks."""
    locked: dict[str, Account] = {}
    for account_id in sorted({value for value in account_ids if value}):
        account = db.get(Account, account_id, with_for_update=True)
        if account is not None:
            locked[account_id] = account
    return locked


def account_balance(db: Session, account_id: str) -> int:
    balance = db.scalar(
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
        ).where(LedgerEntry.account_id == account_id)
    )
    return int(balance or 0)


def active_hold_total(db: Session, account_id: str) -> int:
    total = db.scalar(
        select(func.coalesce(func.sum(Hold.amount_paise), 0)).where(
            Hold.account_id == account_id, Hold.status == "active"
        )
    )
    return int(total or 0)


def available_balance(db: Session, account_id: str) -> int:
    return account_balance(db, account_id) - active_hold_total(db, account_id)


def _debits_today(db: Session, account_id: str) -> int:
    start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    total = db.scalar(
        select(func.coalesce(func.sum(LedgerEntry.amount_paise), 0))
        .join(LedgerTransaction, LedgerEntry.transaction_id == LedgerTransaction.id)
        .where(
            LedgerEntry.account_id == account_id,
            LedgerEntry.direction == "D",
            LedgerEntry.created_at >= start,
            LedgerTransaction.status == "posted",
        )
    )
    return int(total or 0)


def _add_entries(db: Session, transaction_id: str, source_id: str, destination_id: str, amount_paise: int) -> None:
    db.add_all(
        [
            LedgerEntry(
                transaction_id=transaction_id,
                account_id=source_id,
                direction="D",
                amount_paise=amount_paise,
            ),
            LedgerEntry(
                transaction_id=transaction_id,
                account_id=destination_id,
                direction="C",
                amount_paise=amount_paise,
            ),
        ]
    )
    db.flush()


def _store_fraud(db: Session, transaction_id: str, result) -> None:
    db.add(
        FraudScore(
            transaction_id=transaction_id,
            score=result.score,
            model_version=MODEL_VERSION,
            features=result.features,
            top_factors=result.top_factors,
            action=result.action,
        )
    )
    db.flush()


def _index_txn(db: Session, transaction_id: str) -> None:
    txn = db.get(LedgerTransaction, transaction_id)
    if txn is None:
        return
    try:
        index_transaction(db, txn)
    except Exception:
        # Semantic indexing is best-effort; the ledger is the source of truth.
        pass


def _result_from_txn(db: Session, txn: LedgerTransaction, *, replay: bool, message: str) -> LedgerResult:
    fraud = db.scalar(select(FraudScore).where(FraudScore.transaction_id == txn.id))
    approval = db.scalar(select(Approval).where(Approval.transaction_id == txn.id))
    return LedgerResult(
        transaction_id=txn.id,
        status=txn.status,
        replay=replay,
        risk_score=txn.risk_score,
        action=fraud.action if fraud else None,
        top_factors=fraud.top_factors if fraud else [],
        approval_id=approval.id if approval else None,
        message=message,
    )


def _find_replay(db: Session, user_id: str, idempotency_key: str) -> LedgerTransaction | None:
    return db.scalar(
        select(LedgerTransaction).where(
            LedgerTransaction.initiated_by == user_id,
            LedgerTransaction.idempotency_key == idempotency_key,
        )
    )


def create_transfer(
    db: Session,
    *,
    user: User,
    source_account_id: str,
    destination_account_number: str,
    amount_paise: int,
    narration: str,
    idempotency_key: str,
    kind: str = "transfer",
    channel_details: dict | None = None,
) -> LedgerResult:
    with _write_guard(db):
        existing = _find_replay(db, user.id, idempotency_key)
        if existing is not None:
            if (
                existing.source_account_id != source_account_id
                or existing.amount_paise != amount_paise
            ):
                raise Conflict("Idempotency key was already used for a different transfer")
            return _result_from_txn(db, existing, replay=True, message="Replayed the original transfer")

        try:
            result = _create_transfer_locked(
                db,
                user=user,
                source_account_id=source_account_id,
                destination_account_number=destination_account_number,
                amount_paise=amount_paise,
                narration=narration,
                idempotency_key=idempotency_key,
                kind=kind,
                channel_details=channel_details,
            )
            _index_txn(db, result.transaction_id)
            db.commit()
            return result
        except IntegrityError as error:
            db.rollback()
            existing = _find_replay(db, user.id, idempotency_key)
            if existing is not None:
                return _result_from_txn(db, existing, replay=True, message="Replayed the original transfer")
            raise Conflict("The transfer could not be recorded") from error
        except Exception:
            db.rollback()
            raise


def _create_transfer_locked(
    db: Session,
    *,
    user: User,
    source_account_id: str,
    destination_account_number: str,
    amount_paise: int,
    narration: str,
    idempotency_key: str,
    kind: str = "transfer",
    channel_details: dict | None = None,
) -> LedgerResult:
    if amount_paise <= 0 or amount_paise > PER_TXN_MAX_PAISE:
        raise ValidationError("Amount is outside the allowed per-transaction range")

    # Read first for cheap validation, then lock both rows in ascending ID order
    # and re-validate on the locked copies.
    source_probe = db.get(Account, source_account_id)
    if source_probe is None or source_probe.is_internal:
        raise NotFound("Source account not found")
    if user.role == "customer" and source_probe.user_id != user.id:
        raise Forbidden("You can only transfer from your own account")

    destination_probe = db.scalar(
        select(Account).where(
            Account.number == destination_account_number, Account.is_internal.is_(False)
        )
    )
    if destination_probe is None:
        raise NotFound("Destination account not found")
    if destination_probe.id == source_probe.id:
        raise ValidationError("Choose two different accounts")

    locked = _lock_accounts(db, source_probe.id, destination_probe.id)
    source = locked.get(source_probe.id)
    destination = locked.get(destination_probe.id)
    if source is None or destination is None:
        raise NotFound("Account not found")
    if user.role == "customer" and source.user_id != user.id:
        raise Forbidden("You can only transfer from your own account")
    if source.status != "active":
        raise Conflict("Source account is not active")
    if destination.status != "active":
        raise Conflict("Destination account is not active")

    available = available_balance(db, source.id)
    if available < amount_paise:
        raise ValidationError("Insufficient available balance")
    if _debits_today(db, source.id) + active_hold_total(db, source.id) + amount_paise > DAILY_LIMIT_PAISE:
        raise ValidationError("This transfer exceeds the daily limit")

    fraud = score_transfer(
        db,
        source=source,
        amount_paise=amount_paise,
        destination_number=destination.number,
        initiated_by=user.id,
    )

    status = "posted"
    if amount_paise >= HIGH_VALUE_PAISE or fraud.action == "hold":
        status = "pending_approval"
    elif fraud.action == "step_up":
        status = "pending_otp"

    now = datetime.now(UTC)
    txn = LedgerTransaction(
        idempotency_key=idempotency_key,
        kind=kind,
        status=status,
        narration=narration,
        source_account_id=source.id,
        destination_account_id=destination.id,
        amount_paise=amount_paise,
        initiated_by=user.id,
        risk_score=fraud.score,
        posted_at=now if status == "posted" else None,
        decision_reason=fraud.action,
    )
    db.add(txn)
    db.flush()
    _store_fraud(db, txn.id, fraud)

    extra = channel_details or {}
    approval_id = None
    if status == "posted":
        _add_entries(db, txn.id, source.id, destination.id, amount_paise)
        append_audit(
            db,
            action="transfer.posted",
            entity_type="ledger_transaction",
            entity_id=txn.id,
            details={
                "source": source.number,
                "destination": destination.number,
                "amount_paise": amount_paise,
                "risk_score": fraud.score,
                "kind": kind,
                **extra,
            },
            actor=user,
        )
        message = "Transfer posted successfully"
    elif status == "pending_otp":
        db.add(Hold(account_id=source.id, transaction_id=txn.id, amount_paise=amount_paise))
        append_audit(
            db,
            action="transfer.pending_otp",
            entity_type="ledger_transaction",
            entity_id=txn.id,
            details={"amount_paise": amount_paise, "risk_score": fraud.score},
            actor=user,
        )
        message = "Step-up verification required. Enter the demo OTP to confirm."
    else:
        db.add(Hold(account_id=source.id, transaction_id=txn.id, amount_paise=amount_paise))
        approval = Approval(transaction_id=txn.id, requested_by=user.id, status="pending")
        db.add(approval)
        db.flush()
        approval_id = approval.id
        append_audit(
            db,
            action="transfer.pending_approval",
            entity_type="ledger_transaction",
            entity_id=txn.id,
            details={
                "amount_paise": amount_paise,
                "risk_score": fraud.score,
                "approval_id": approval.id,
            },
            actor=user,
        )
        message = "This transfer needs branch-manager approval before it is posted."

    return LedgerResult(
        transaction_id=txn.id,
        status=status,
        risk_score=fraud.score,
        action=fraud.action,
        top_factors=fraud.top_factors,
        approval_id=approval_id,
        message=message,
    )


def confirm_otp(db: Session, *, user: User, transaction_id: str, code: str) -> LedgerResult:
    with _write_guard(db):
        try:
            txn = db.get(LedgerTransaction, transaction_id, with_for_update=True)
            if txn is None:
                raise NotFound("Transfer not found")
            if txn.initiated_by != user.id:
                raise Forbidden("This transfer belongs to another user")
            if txn.status != "pending_otp":
                raise Conflict("This transfer is not awaiting OTP confirmation")
            if not DEMO_OTP_ENABLED:
                append_audit(
                    db,
                    action="transfer.otp_unavailable",
                    entity_type="ledger_transaction",
                    entity_id=txn.id,
                    details={"reason": "otp_provider_not_configured"},
                    actor=user,
                )
                db.commit()
                raise ValidationError("OTP provider is not configured")
            if code != DEMO_OTP:
                append_audit(
                    db,
                    action="transfer.otp_failed",
                    entity_type="ledger_transaction",
                    entity_id=txn.id,
                    details={},
                    actor=user,
                )
                db.commit()
                raise ValidationError("Incorrect OTP")

            hold = db.scalar(select(Hold).where(Hold.transaction_id == txn.id, Hold.status == "active"))
            if hold is not None:
                hold.status = "captured"
            _add_entries(db, txn.id, txn.source_account_id, txn.destination_account_id, txn.amount_paise)
            txn.status = "posted"
            txn.posted_at = datetime.now(UTC)
            append_audit(
                db,
                action="transfer.otp_confirmed",
                entity_type="ledger_transaction",
                entity_id=txn.id,
                details={"amount_paise": txn.amount_paise},
                actor=user,
            )
            _index_txn(db, txn.id)
            db.commit()
            return _result_from_txn(db, txn, replay=False, message="Transfer posted after step-up verification")
        except Exception:
            db.rollback()
            raise


def decide_approval(
    db: Session,
    *,
    approver: User,
    approval_id: str,
    decision: str,
    reason: str,
) -> Approval:
    with _write_guard(db):
        try:
            approval = db.get(Approval, approval_id, with_for_update=True)
            if approval is None:
                raise NotFound("Approval not found")
            if approval.status != "pending":
                raise Conflict("This approval has already been decided")
            if approval.requested_by == approver.id:
                raise Forbidden("Maker-checker: you cannot approve your own transaction")

            txn = db.get(LedgerTransaction, approval.transaction_id, with_for_update=True)
            if txn is None:
                raise NotFound("Transaction not found")

            # Serialise with concurrent transfers/approvals on the same accounts
            # before re-checking funds and posting.
            _lock_accounts(db, txn.source_account_id, txn.destination_account_id)

            if approver.role == "manager":
                if not approver.branch_id:
                    raise Forbidden("Branch assignment required to decide approvals")
                source_branch = db.scalar(
                    select(Account.branch_id).where(Account.id == txn.source_account_id)
                )
                destination_branch = db.scalar(
                    select(Account.branch_id).where(Account.id == txn.destination_account_id)
                )
                if approver.branch_id not in {source_branch, destination_branch}:
                    raise Forbidden("This approval belongs to another branch")

            now = datetime.now(UTC)
            hold = db.scalar(select(Hold).where(Hold.transaction_id == txn.id, Hold.status == "active"))

            if decision == "approve":
                source = db.get(Account, txn.source_account_id)
                destination = db.get(Account, txn.destination_account_id)
                if source is None or destination is None:
                    raise NotFound("Account not found")
                if source.status != "active" or destination.status != "active":
                    raise Conflict("An account on this transaction is no longer active")
                if txn.kind in {"transfer", "cash_withdrawal"}:
                    if account_balance(db, txn.source_account_id) < txn.amount_paise:
                        raise ValidationError("Account no longer has sufficient available balance")
                if hold is not None:
                    hold.status = "captured"
                _add_entries(db, txn.id, txn.source_account_id, txn.destination_account_id, txn.amount_paise)
                txn.status = "posted"
                txn.approved_by = approver.id
                txn.posted_at = now
                approval.status = "approved"
                append_audit(
                    db,
                    action="approval.approved",
                    entity_type="approval",
                    entity_id=approval.id,
                    details={"transaction_id": txn.id, "amount_paise": txn.amount_paise},
                    actor=approver,
                )
            else:
                if hold is not None:
                    hold.status = "released"
                txn.status = "rejected"
                approval.status = "rejected"
                append_audit(
                    db,
                    action="approval.rejected",
                    entity_type="approval",
                    entity_id=approval.id,
                    details={"transaction_id": txn.id, "reason": reason},
                    actor=approver,
                )

            approval.approver_id = approver.id
            approval.reason = reason
            approval.decided_at = now
            _index_txn(db, txn.id)
            db.commit()
            return approval
        except Exception:
            db.rollback()
            raise


def teller_cash(
    db: Session,
    *,
    teller: User,
    account_number: str,
    amount_paise: int,
    narration: str,
    action: str,
    idempotency_key: str,
) -> LedgerResult:
    kind = "cash_deposit" if action == "deposit" else "cash_withdrawal"
    with _write_guard(db):
        existing = _find_replay(db, teller.id, idempotency_key)
        if existing is not None:
            return _result_from_txn(db, existing, replay=True, message="Replayed the original cash transaction")
        try:
            account_probe = db.scalar(
                select(Account).where(
                    Account.number == account_number, Account.is_internal.is_(False)
                )
            )
            settlement_probe = db.scalar(select(Account).where(Account.is_internal.is_(True)).limit(1))
            if account_probe is None:
                raise NotFound("Customer account not found")
            if teller.branch_id is None or account_probe.branch_id != teller.branch_id:
                raise Forbidden("This account belongs to another branch")
            if settlement_probe is None:
                raise Conflict("Settlement account is not configured")
            if amount_paise <= 0 or amount_paise > PER_TXN_MAX_PAISE:
                raise ValidationError("Amount is outside the allowed range")

            locked = _lock_accounts(db, account_probe.id, settlement_probe.id)
            account = locked.get(account_probe.id)
            settlement = locked.get(settlement_probe.id)
            if account is None or settlement is None:
                raise NotFound("Account not found")
            if account.status != "active":
                raise Conflict("Account is not active")

            if action == "withdraw":
                if available_balance(db, account.id) < amount_paise:
                    raise ValidationError("Insufficient available balance")
                source, destination = account, settlement
            else:
                source, destination = settlement, account

            pending = amount_paise >= TELLER_HIGH_VALUE_PAISE
            status = "pending_approval" if pending else "posted"
            txn = LedgerTransaction(
                idempotency_key=idempotency_key,
                kind=kind,
                status=status,
                narration=narration,
                source_account_id=source.id,
                destination_account_id=destination.id,
                amount_paise=amount_paise,
                initiated_by=teller.id,
                posted_at=datetime.now(UTC) if not pending else None,
            )
            db.add(txn)
            db.flush()

            approval_id = None
            if pending:
                if action == "withdraw":
                    db.add(Hold(account_id=account.id, transaction_id=txn.id, amount_paise=amount_paise))
                approval = Approval(transaction_id=txn.id, requested_by=teller.id, status="pending")
                db.add(approval)
                db.flush()
                approval_id = approval.id
                append_audit(
                    db,
                    action=f"cash.{action}.pending_approval",
                    entity_type="ledger_transaction",
                    entity_id=txn.id,
                    details={"account": account.number, "amount_paise": amount_paise, "approval_id": approval.id},
                    actor=teller,
                )
                message = "Cash transaction needs manager approval (maker-checker)."
            else:
                _add_entries(db, txn.id, source.id, destination.id, amount_paise)
                append_audit(
                    db,
                    action=f"cash.{action}.posted",
                    entity_type="ledger_transaction",
                    entity_id=txn.id,
                    details={"account": account.number, "amount_paise": amount_paise},
                    actor=teller,
                )
                message = f"Cash {action} posted successfully"

            _index_txn(db, txn.id)
            db.commit()
            return LedgerResult(
                transaction_id=txn.id,
                status=status,
                approval_id=approval_id,
                message=message,
            )
        except Exception:
            db.rollback()
            raise


def reverse_transaction(
    db: Session,
    *,
    user: User,
    transaction_id: str,
    reason: str,
    idempotency_key: str,
) -> LedgerResult:
    """Create an append-only reversing transaction for a posted transaction.

    The original row is never mutated. A reversal swaps the debit/credit sides
    and is linked through ``LedgerTransaction.reversal_of_id`` (unique, so a
    transaction can be reversed at most once).
    """
    with _write_guard(db):
        existing = _find_replay(db, user.id, idempotency_key)
        if existing is not None:
            if existing.reversal_of_id != transaction_id:
                raise Conflict("Idempotency key was already used for a different reversal")
            return _result_from_txn(db, existing, replay=True, message="Replayed the original reversal")

        try:
            original = db.get(LedgerTransaction, transaction_id, with_for_update=True)
            if original is None:
                raise NotFound("Transaction not found")
            if original.status != "posted":
                raise Conflict("Only posted transactions can be reversed")
            if original.kind == "reversal" or original.reversal_of_id is not None:
                raise Conflict("A reversal cannot itself be reversed")
            if original.source_account_id is None or original.destination_account_id is None:
                raise Conflict("This transaction cannot be reversed")

            already = db.scalar(
                select(LedgerTransaction.id).where(LedgerTransaction.reversal_of_id == original.id)
            )
            if already is not None:
                raise Conflict("This transaction has already been reversed")

            source = db.get(Account, original.source_account_id)
            destination = db.get(Account, original.destination_account_id)
            if source is None or destination is None:
                raise Conflict("An account on this transaction no longer exists")

            if user.role == "manager":
                if not user.branch_id:
                    raise Forbidden("Branch assignment required to reverse transactions")
                branches = {
                    db.scalar(select(Account.branch_id).where(Account.id == source.id)),
                    db.scalar(select(Account.branch_id).where(Account.id == destination.id)),
                }
                if user.branch_id not in branches:
                    raise Forbidden("This transaction belongs to another branch")

            # Lock both accounts in stable order before writing entries.
            _lock_accounts(db, original.source_account_id, original.destination_account_id)

            now = datetime.now(UTC)
            reversal = LedgerTransaction(
                idempotency_key=idempotency_key,
                kind="reversal",
                status="posted",
                narration=f"Reversal: {original.narration}",
                source_account_id=original.destination_account_id,
                destination_account_id=original.source_account_id,
                amount_paise=original.amount_paise,
                initiated_by=user.id,
                approved_by=user.id,
                risk_score=None,
                decision_reason=f"reversal_of:{original.id}",
                reversal_of_id=original.id,
                posted_at=now,
            )
            db.add(reversal)
            db.flush()
            _add_entries(
                db,
                reversal.id,
                reversal.source_account_id,
                reversal.destination_account_id,
                reversal.amount_paise,
            )
            append_audit(
                db,
                action="transfer.reversed",
                entity_type="ledger_transaction",
                entity_id=original.id,
                details={
                    "reversal_transaction_id": reversal.id,
                    "amount_paise": reversal.amount_paise,
                    "reason": reason,
                    "source": source.number,
                    "destination": destination.number,
                },
                actor=user,
            )
            enqueue_event(
                db,
                topic="ledger.transaction_reversed",
                aggregate_type="ledger_transaction",
                aggregate_id=reversal.id,
                payload={
                    "original_transaction_id": original.id,
                    "reversal_transaction_id": reversal.id,
                    "amount_paise": reversal.amount_paise,
                    "reason": reason,
                },
            )
            _index_txn(db, reversal.id)
            db.commit()
            return LedgerResult(
                transaction_id=reversal.id,
                status=reversal.status,
                message="Reversal posted successfully",
            )
        except Exception:
            db.rollback()
            raise
