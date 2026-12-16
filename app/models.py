"""Expanded relational model for the advanced demo.

Money is stored as integer paise in BIGINT. Ledger and audit tables are
append-only; corrections are represented as new reversing transactions.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    LargeBinary,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base

JSONType = JSON().with_variant(JSONB, "postgresql")


def new_id() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(UTC)


class Branch(Base):
    __tablename__ = "branches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    ifsc: Mapped[str] = mapped_column(String(11), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    city: Mapped[str] = mapped_column(String(80), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('customer','teller','manager','compliance','auditor','admin','super_admin','finance_officer','kyc_officer','loan_officer')", name="ck_user_role"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    branch_id: Mapped[str | None] = mapped_column(ForeignKey("branches.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    mfa_enrolled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class LoginThrottle(Base):
    """Per-email failed-login counter with a temporary lockout window."""

    __tablename__ = "login_throttles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    window_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    family_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    device: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    replaced_by: Mapped[str | None] = mapped_column(String(36), nullable=True)


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = (
        CheckConstraint("status IN ('active','frozen','dormant','closed')", name="ck_account_status"),
        Index("ix_accounts_user", "user_id"),
        Index("ix_accounts_branch", "branch_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    branch_id: Mapped[str | None] = mapped_column(ForeignKey("branches.id"), nullable=True)
    number: Mapped[str] = mapped_column(String(24), unique=True, nullable=False, index=True)
    holder_name: Mapped[str] = mapped_column(String(120), nullable=False)
    account_type: Mapped[str] = mapped_column(String(32), nullable=False)
    currency: Mapped[str] = mapped_column(String(3), default="INR", nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    is_internal: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kyc_tier: Mapped[str] = mapped_column(String(16), default="full", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class LedgerTransaction(Base):
    __tablename__ = "ledger_transactions"
    __table_args__ = (
        UniqueConstraint("initiated_by", "idempotency_key", name="uq_txn_initiator_idempotency"),
        CheckConstraint("amount_paise > 0", name="ck_txn_amount_positive"),
        Index("ix_txn_status", "status"),
        Index("ix_txn_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    idempotency_key: Mapped[str | None] = mapped_column(String(100), nullable=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="posted", nullable=False)
    narration: Mapped[str] = mapped_column(String(240), nullable=False)
    source_account_id: Mapped[str | None] = mapped_column(ForeignKey("accounts.id"), nullable=True)
    destination_account_id: Mapped[str | None] = mapped_column(ForeignKey("accounts.id"), nullable=True)
    amount_paise: Mapped[int] = mapped_column(BigInteger, nullable=False)
    initiated_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(String(240), nullable=True)
    reversal_of_id: Mapped[str | None] = mapped_column(
        ForeignKey("ledger_transactions.id"), nullable=True, unique=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    posted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class LedgerEntry(Base):
    __tablename__ = "ledger_entries"
    __table_args__ = (
        CheckConstraint("direction IN ('D','C')", name="ck_entry_direction"),
        CheckConstraint("amount_paise > 0", name="ck_entry_amount_positive"),
        Index("ix_entries_transaction", "transaction_id"),
        Index("ix_entries_account_created", "account_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    transaction_id: Mapped[str] = mapped_column(ForeignKey("ledger_transactions.id"), nullable=False)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"), nullable=False)
    direction: Mapped[str] = mapped_column(String(1), nullable=False)
    amount_paise: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Hold(Base):
    """Reserves funds for transfers awaiting OTP or manager approval."""

    __tablename__ = "holds"
    __table_args__ = (Index("ix_holds_account_status", "account_id", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"), nullable=False)
    transaction_id: Mapped[str] = mapped_column(ForeignKey("ledger_transactions.id"), nullable=False, unique=True)
    amount_paise: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (Index("ix_approvals_status", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    transaction_id: Mapped[str] = mapped_column(ForeignKey("ledger_transactions.id"), nullable=False, unique=True)
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    approver_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    reason: Mapped[str | None] = mapped_column(String(240), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FraudScore(Base):
    __tablename__ = "fraud_scores"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    transaction_id: Mapped[str] = mapped_column(ForeignKey("ledger_transactions.id"), nullable=False, unique=True)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    features: Mapped[dict] = mapped_column(JSONType, nullable=False)
    top_factors: Mapped[list] = mapped_column(JSONType, nullable=False)
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Payee(Base):
    __tablename__ = "payees"
    __table_args__ = (UniqueConstraint("user_id", "account_number", name="uq_payee_user_account"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    account_number: Mapped[str] = mapped_column(String(24), nullable=False)
    ifsc: Mapped[str | None] = mapped_column(String(11), nullable=True)
    bank_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_occurred", "occurred_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    actor_role: Mapped[str] = mapped_column(String(24), nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(60), nullable=False)
    entity_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[dict] = mapped_column(JSONType, nullable=False)
    payload: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)


class AmlAlert(Base):
    __tablename__ = "aml_alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id"), nullable=False)
    pattern: Mapped[str] = mapped_column(String(60), nullable=False)
    evidence: Mapped[dict] = mapped_column(JSONType, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="open", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SearchDocument(Base):
    """Embedded text for semantic search over audit and transaction records."""

    __tablename__ = "search_documents"
    __table_args__ = (
        UniqueConstraint("source_type", "source_id", name="uq_search_source"),
        Index("ix_search_source", "source_type", "source_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    source_type: Mapped[str] = mapped_column(String(24), nullable=False)
    source_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    doc_metadata: Mapped[dict] = mapped_column(JSONType, nullable=False)
    embedding: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), default="potion-base-8M-v1", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    __table_args__ = (Index("ix_password_reset_user", "user_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OutboxEvent(Base):
    """Transactional outbox for reliable async integrations (notifications, indexing, anchoring)."""

    __tablename__ = "outbox_events"
    __table_args__ = (Index("ix_outbox_status_created", "status", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    topic: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    aggregate_type: Mapped[str] = mapped_column(String(60), nullable=False)
    aggregate_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload: Mapped[dict] = mapped_column(JSONType, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)  # pending|processing|sent|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

class AuditAnchor(Base):
    """Recorded audit-chain heads. In production, also store signature + external WORM reference."""

    __tablename__ = "audit_anchors"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False)
    note: Mapped[str | None] = mapped_column(String(240), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)

class EodRun(Base):
    """Persisted end-of-day reconciliation snapshot."""

    __tablename__ = "eod_runs"
    __table_args__ = (Index("ix_eod_business_date", "business_date"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    business_date: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # balanced|exception
    details: Mapped[dict] = mapped_column(JSONType, nullable=False)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# ---------------------------------------------------------------------------
# KYC (Know Your Customer) Module
# ---------------------------------------------------------------------------

class KycRecord(Base):
    """Customer KYC verification record."""

    __tablename__ = "kyc_records"
    __table_args__ = (
        Index("ix_kyc_customer", "customer_id"),
        Index("ix_kyc_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    customer_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    verification_type: Mapped[str] = mapped_column(String(40), nullable=False)  # identity, address, income
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="PENDING")  # PENDING, DOCUMENT_SUBMITTED, UNDER_REVIEW, VERIFIED, REJECTED, EXPIRED
    reviewed_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(String(240), nullable=True)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, onupdate=utcnow)


class KycDocument(Base):
    """KYC document submission."""

    __tablename__ = "kyc_documents"
    __table_args__ = (Index("ix_kyc_doc_customer", "customer_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    customer_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    document_type: Mapped[str] = mapped_column(String(50), nullable=False)  # passport, aadhaar, pan, utility_bill
    document_number: Mapped[str | None] = mapped_column(String(50), nullable=True)
    storage_reference: Mapped[str] = mapped_column(Text, nullable=False)  # encrypted reference to object storage
    verification_status: Mapped[str] = mapped_column(String(20), default="PENDING")  # PENDING, VERIFIED, REJECTED
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by: Mapped[str | None] = mapped_column(String(36), nullable=True)


# ---------------------------------------------------------------------------
# Loan Module
# ---------------------------------------------------------------------------

class Loan(Base):
    """Loan account."""

    __tablename__ = "loans"
    __table_args__ = (
        Index("ix_loan_customer", "customer_id"),
        Index("ix_loan_status", "status"),
        Index("ix_loan_number", "loan_number", unique=True),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    customer_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    loan_number: Mapped[str] = mapped_column(String(50), nullable=False)
    loan_type: Mapped[str] = mapped_column(String(40), nullable=False)  # home, vehicle, personal, business
    principal_amount: Mapped[int] = mapped_column(BigInteger, nullable=False)  # paise
    interest_rate: Mapped[float] = mapped_column(nullable=False)  # annual percentage rate
    tenure_months: Mapped[int] = mapped_column(Integer, nullable=False)
    outstanding_principal: Mapped[int] = mapped_column(BigInteger, nullable=False)  # paise
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending, approved, disbursed, active, closed, defaulted
    approved_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    disbursed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, onupdate=utcnow)


class LoanRepayment(Base):
    """Loan repayment/installment record."""

    __tablename__ = "loan_repayments"
    __table_args__ = (
        Index("ix_loan_repayment_loan", "loan_id"),
        Index("ix_loan_repayment_due", "due_date"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    loan_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    installment_number: Mapped[int] = mapped_column(Integer, nullable=False)
    principal_component: Mapped[int] = mapped_column(BigInteger, nullable=False)  # paise
    interest_component: Mapped[int] = mapped_column(BigInteger, nullable=False)  # paise
    total_amount: Mapped[int] = mapped_column(BigInteger, nullable=False)  # paise
    due_date: Mapped[date] = mapped_column(Date, nullable=False)
    paid_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    payment_status: Mapped[str] = mapped_column(String(20), default="pending")  # pending, paid, partial, overdue
    transaction_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# ---------------------------------------------------------------------------
# Card Module
# ---------------------------------------------------------------------------

class Card(Base):
    """Debit/credit card."""

    __tablename__ = "cards"
    __table_args__ = (
        Index("ix_card_account", "account_id"),
        Index("ix_card_number", "card_number", unique=True),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    card_number: Mapped[str] = mapped_column(String(19), nullable=False)
    card_type: Mapped[str] = mapped_column(String(20), nullable=False)  # debit, credit
    card_status: Mapped[str] = mapped_column(String(20), default="inactive")  # inactive, active, blocked, expired
    cvv_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    pin_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expiry_month: Mapped[int] = mapped_column(Integer, nullable=False)
    expiry_year: Mapped[int] = mapped_column(Integer, nullable=False)
    daily_limit_paise: Mapped[int] = mapped_column(BigInteger, default=50_000_000)  # ₹5,00,000
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ---------------------------------------------------------------------------
# Ledger Accounts (Chart of Accounts)
# ---------------------------------------------------------------------------

class LedgerAccount(Base):
    """Chart of accounts for double-entry ledger."""

    __tablename__ = "ledger_accounts"
    __table_args__ = (
        Index("ix_ledger_code", "ledger_code", unique=True),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    ledger_code: Mapped[str] = mapped_column(String(20), nullable=False, unique=True)
    ledger_name: Mapped[str] = mapped_column(String(100), nullable=False)
    account_type: Mapped[str] = mapped_column(String(30), nullable=False)  # asset, liability, equity, income, expense
    currency: Mapped[str] = mapped_column(String(3), default="INR", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="active", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class JournalEntry(Base):
    """Double-entry journal entry header."""

    __tablename__ = "journal_entries"
    __table_args__ = (
        Index("ix_journal_transaction", "transaction_id"),
        Index("ix_journal_reference", "journal_reference"),
        Index("ix_journal_posting", "posting_date"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    transaction_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    journal_reference: Mapped[str] = mapped_column(String(100), nullable=False)
    posting_date: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="posted", nullable=False)  # posted, reversed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class JournalLine(Base):
    """Individual debit/credit line within a journal entry."""

    __tablename__ = "journal_lines"
    __table_args__ = (
        Index("ix_journal_line_entry", "journal_entry_id"),
        Index("ix_journal_line_account", "ledger_account_id"),
        CheckConstraint("debit_amount > 0 OR credit_amount > 0", name="ck_journal_line_amount"),
        CheckConstraint("NOT (debit_amount > 0 AND credit_amount > 0)", name="ck_journal_line_not_both"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    journal_entry_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    ledger_account_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    debit_amount: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)  # paise
    credit_amount: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)  # paise
    currency: Mapped[str] = mapped_column(String(3), default="INR", nullable=False)


# ---------------------------------------------------------------------------
# Interest Configuration
# ---------------------------------------------------------------------------

class InterestConfiguration(Base):
    """Interest rate configuration per account type."""

    __tablename__ = "interest_configurations"
    __table_args__ = (
        Index("ix_interest_account_type", "account_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_type: Mapped[str] = mapped_column(String(30), nullable=False, unique=True)
    annual_rate: Mapped[float] = mapped_column(nullable=False)  # percentage rate
    compounding_frequency: Mapped[str] = mapped_column(String(20), default="monthly")  # daily, monthly, quarterly, yearly
    effective_from: Mapped[date] = mapped_column(Date, nullable=False)
    effective_to: Mapped[date | None] = mapped_column(Date, nullable=True)
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# ---------------------------------------------------------------------------
# Notification Template
# ---------------------------------------------------------------------------

class NotificationTemplate(Base):
    """Template for notification messages (SMS, email, push)."""

    __tablename__ = "notification_templates"
    __table_args__ = (
        Index("ix_notification_template_type", "template_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    template_type: Mapped[str] = mapped_column(String(40), nullable=False)  # transfer_credit, transfer_debit, otp, alert
    channel: Mapped[str] = mapped_column(String(20), nullable=False)  # sms, email, push
    subject: Mapped[str | None] = mapped_column(String(200), nullable=True)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, onupdate=utcnow)
