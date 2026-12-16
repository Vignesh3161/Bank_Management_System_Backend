"""Pydantic request/response schemas."""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
_COMMON_PASSWORDS = {
    "password", "password1", "password123", "12345678", "123456789",
    "qwerty123", "letmein", "welcome1", "admin123", "iloveyou",
}


def _validate_password_strength(value: str) -> str:
    if len(value) < 10:
        raise ValueError("Password must be at least 10 characters")
    if value.lower() in _COMMON_PASSWORDS:
        raise ValueError("Choose a less common password")
    if not any(char.islower() for char in value):
        raise ValueError("Password must include a lowercase letter")
    if not any(char.isupper() for char in value):
        raise ValueError("Password must include an uppercase letter")
    if not any(char.isdigit() for char in value):
        raise ValueError("Password must include a number")
    return value


# --- Auth -------------------------------------------------------------------

class RegisterIn(BaseModel):
    email: str = Field(min_length=5, max_length=255, pattern=EMAIL_PATTERN)
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(min_length=2, max_length=120)

    @field_validator("password")
    @classmethod
    def password_is_strong(cls, value: str) -> str:
        return _validate_password_strength(value)


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def password_is_strong(cls, value: str) -> str:
        return _validate_password_strength(value)


class SessionOut(BaseModel):
    id: str
    device: str | None
    created_at: datetime
    expires_at: datetime


class PasswordChangeOut(BaseModel):
    message: str
    sessions_revoked: int


class LoginIn(BaseModel):
    email: str = Field(min_length=5, max_length=255, pattern=EMAIL_PATTERN)
    password: str = Field(min_length=1, max_length=128)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=10)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    full_name: str
    role: str
    branch_id: str | None
    status: str
    mfa_enrolled: bool
    created_at: datetime


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class RoleUpdateIn(BaseModel):
    role: Literal["customer", "teller", "manager", "compliance", "auditor", "admin"]


class UserStatusIn(BaseModel):
    status: Literal["active", "suspended"]


# --- Accounts / ledger ------------------------------------------------------

class AccountOut(BaseModel):
    id: str
    number: str
    holder_name: str
    account_type: str
    currency: str
    status: str
    kyc_tier: str
    branch_id: str | None
    balance_paise: int
    available_paise: int


class AccountStatusIn(BaseModel):
    status: Literal["active", "frozen", "dormant", "closed"]


class TransactionOut(BaseModel):
    id: str
    kind: str
    status: str
    narration: str
    amount_paise: int
    direction: Literal["D", "C"]
    risk_score: int | None
    category: str = "Other"
    created_at: datetime


class StatementRow(TransactionOut):
    running_balance_paise: int


class TransferIn(BaseModel):
    source_account_id: str
    destination_account_number: str = Field(min_length=6, max_length=24)
    amount_paise: int = Field(gt=0, le=50_000_000)
    narration: str = Field(default="Account transfer", min_length=1, max_length=240)


class TransferOut(BaseModel):
    transaction_id: str
    status: str
    risk_score: int | None = None
    action: str | None = None
    top_factors: list[dict] = Field(default_factory=list)
    requires_otp: bool = False
    approval_id: str | None = None
    reversal_of_id: str | None = None
    reversal_transaction_id: str | None = None
    message: str


class ReversalIn(BaseModel):
    reason: str = Field(default="Operational correction", min_length=3, max_length=240)


class OtpIn(BaseModel):
    code: str = Field(min_length=4, max_length=8)


class TellerCashIn(BaseModel):
    account_number: str = Field(min_length=6, max_length=24)
    amount_paise: int = Field(gt=0, le=50_000_000)
    narration: str = Field(default="Teller cash transaction", max_length=240)


# --- Approvals --------------------------------------------------------------

class ApprovalOut(BaseModel):
    id: str
    transaction_id: str
    requested_by: str
    requested_by_name: str | None
    approver_id: str | None
    status: str
    reason: str | None
    amount_paise: int
    narration: str
    source_account_id: str | None
    destination_account_id: str | None
    risk_score: int | None
    top_factors: list[dict] = Field(default_factory=list)
    created_at: datetime
    decided_at: datetime | None


class ApprovalDecisionIn(BaseModel):
    decision: Literal["approve", "reject"]
    reason: str = Field(default="", max_length=240)


# --- Payees -----------------------------------------------------------------

class PayeeIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    account_number: str = Field(min_length=6, max_length=24)
    ifsc: str | None = Field(default=None, max_length=11)
    bank_name: str | None = Field(default=None, max_length=120)


class PayeeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    account_number: str
    ifsc: str | None
    bank_name: str | None
    created_at: datetime


# --- Audit ------------------------------------------------------------------

class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    occurred_at: datetime
    actor_id: str | None
    actor_role: str
    action: str
    entity_type: str
    entity_id: str | None
    ip: str | None
    request_id: str
    details: dict
    prev_hash: str
    row_hash: str


class VerifyOut(BaseModel):
    ok: bool
    checked: int
    head: str
    first_bad_id: int | None = None
    reason: str | None = None


class MessageOut(BaseModel):
    message: str


class PasswordResetRequestIn(BaseModel):
    email: str = Field(min_length=5, max_length=255, pattern=EMAIL_PATTERN)


class PasswordResetRequestOut(BaseModel):
    message: str
    reset_token: str | None = None
    expires_in_minutes: int


class PasswordResetConfirmIn(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def password_is_strong(cls, value: str) -> str:
        return _validate_password_strength(value)


class MfaSetupOut(BaseModel):
    secret: str
    otpauth_uri: str
    issuer: str


class MfaConfirmIn(BaseModel):
    code: str = Field(min_length=6, max_length=10)


class MfaDisableIn(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=10)


class ConfigIssueOut(BaseModel):
    level: Literal["error", "warning"]
    message: str


class OutboxEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    topic: str
    aggregate_type: str
    aggregate_id: str | None
    payload: dict
    status: str
    attempts: int
    last_error: str | None
    created_at: datetime
    available_at: datetime
    processed_at: datetime | None

class AuditAnchorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    head_hash: str
    record_count: int
    note: str | None
    created_at: datetime
    created_by: str | None


class ReconciliationOut(BaseModel):
    business_date: date
    status: str
    checked_at: datetime
    details: dict


class EodRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    business_date: date
    status: str
    details: dict
    created_by: str | None
    created_at: datetime


# --- AI insights ------------------------------------------------------------

class InsightCategoryOut(BaseModel):
    name: str
    spent_paise: int
    share_pct: float
    count: int


class InsightAnomalyOut(BaseModel):
    transaction_id: str
    narration: str
    amount_paise: int
    category: str
    severity: Literal["high", "medium"]
    reason: str
    score: float
    occurred_at: datetime


class InsightDailyPointOut(BaseModel):
    date: str
    spent_paise: int
    received_paise: int


class InsightRecurringOut(BaseModel):
    narration: str
    category: str
    avg_paise: int
    occurrences: int
    direction: Literal["D", "C"]
    cadence: str


class InsightRecommendationOut(BaseModel):
    title: str
    detail: str
    impact: Literal["high", "medium", "positive"]


class InsightsOut(BaseModel):
    account_ids: list[str]
    period_days: int
    generated_at: datetime
    model: str
    currency: str = "INR"
    scope: Literal["personal", "branch", "enterprise"] = "personal"
    viewer_role: str = "customer"
    role_context: dict[str, int | str] = {}
    total_spent_paise: int
    total_received_paise: int
    net_paise: int
    transaction_count: int
    previous_spent_paise: int
    spend_change_pct: float | None
    forecast_next_30d_paise: int
    projected_inflow_30d_paise: int = 0
    net_30d_paise: int = 0
    recurring_paise: int = 0
    discretionary_paise: int = 0
    health_score: int = 50
    health_label: str = "Balanced"
    savings_rate_pct: float | None = None
    volatility_pct: float | None = None
    top_category: str | None
    categories: list[InsightCategoryOut]
    anomalies: list[InsightAnomalyOut]
    daily_series: list[InsightDailyPointOut] = []
    recurring_items: list[InsightRecurringOut] = []
    recommendations: list[InsightRecommendationOut] = []
    highlights: list[str]

    # --- Production AI enhancements ---
    forecasts: dict[str, dict] = {}  # 7d/30d/90d with confidence bands
    persona: str | None = None  # spending behavior persona
    behavior_features: dict[str, float | int] = {}  # normalized behavior vector
    stress_tests: list[dict] = []  # Monte Carlo stress scenarios
    merchant_graph: list[dict] = []  # co-occurrence merchant pairs


class InsightChatTurn(BaseModel):
    role: Literal["user", "assistant"]
    text: str = Field(min_length=1, max_length=600)


class InsightAskIn(BaseModel):
    question: str = Field(min_length=2, max_length=240)
    account_id: str | None = None
    days: int = Field(default=30, ge=7, le=90)
    history: list[InsightChatTurn] = Field(default_factory=list, max_length=12)


class InsightAskOut(BaseModel):
    question: str
    answer: str
    matched_topic: str
    supporting_facts: list[str] = []
    follow_ups: list[str] = []


class InsightStatusOut(BaseModel):
    enabled: bool
    model: str
    provider: str


# ---------------------------------------------------------------------------
# KYC Schemas
# ---------------------------------------------------------------------------

class KycRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    customer_id: str
    customer_name: str | None = None
    customer_email: str | None = None
    verification_type: str
    status: str
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    rejection_reason: str | None = None
    risk_score: int | None = None
    expires_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class KycDocumentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    customer_id: str
    document_type: str
    document_number: str | None = None
    storage_reference: str
    verification_status: str
    uploaded_at: datetime
    verified_at: datetime | None = None
    verified_by: str | None = None


class KycSubmitIn(BaseModel):
    verification_type: str = Field(min_length=1, max_length=40)
    document_type: str = Field(min_length=1, max_length=50)
    document_number: str | None = Field(default=None, max_length=50)
    # storage_reference is provided by the upload service


# ---------------------------------------------------------------------------
# Loan Schemas
# ---------------------------------------------------------------------------

class LoanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    customer_id: str
    loan_number: str
    loan_type: str
    principal_amount: int
    interest_rate: float
    tenure_months: int
    outstanding_principal: int
    status: str
    approved_by: str | None = None
    approved_at: datetime | None = None
    disbursed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class LoanRepaymentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    loan_id: str
    installment_number: int
    principal_component: int
    interest_component: int
    total_amount: int
    due_date: date
    paid_date: date | None = None
    payment_status: str
    transaction_id: str | None = None
    created_at: datetime


class LoanApplyIn(BaseModel):
    loan_type: str = Field(min_length=1, max_length=40)
    principal_amount: int = Field(gt=0)
    interest_rate: float = Field(gt=0)
    tenure_months: int = Field(gt=0, le=360)


class LoanDecisionIn(BaseModel):
    decision: Literal["approve", "reject"]
    reason: str = Field(default="", max_length=240)


# ---------------------------------------------------------------------------
# Card Schemas
# ---------------------------------------------------------------------------

class CardOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    account_id: str
    card_number: str  # masked
    card_type: str
    card_status: str
    expiry_month: int
    expiry_year: int
    daily_limit_paise: int
    created_at: datetime
    activated_at: datetime | None = None


class CardRequestIn(BaseModel):
    account_id: str
    card_type: str = Field(min_length=1, max_length=20)  # debit, credit


# ---------------------------------------------------------------------------
# Ledger Schemas
# ---------------------------------------------------------------------------

class LedgerAccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    ledger_code: str
    ledger_name: str
    account_type: str
    currency: str
    status: str


class JournalLineOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    journal_entry_id: str
    ledger_account_id: str
    debit_amount: int
    credit_amount: int
    currency: str


class JournalEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    transaction_id: str
    journal_reference: str
    posting_date: date
    status: str
    lines: list[JournalLineOut] = []
    created_at: datetime


# ---------------------------------------------------------------------------
# Interest Schemas
# ---------------------------------------------------------------------------

class InterestConfigurationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    account_type: str
    annual_rate: float
    compounding_frequency: str
    effective_from: date
    effective_to: date | None = None
    is_active: bool
    created_at: datetime


# ---------------------------------------------------------------------------
# Notification Template Schemas
# ---------------------------------------------------------------------------

class NotificationTemplateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    template_type: str
    channel: str
    subject: str | None = None
    body: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# UPI & QR Payment Schemas
# ---------------------------------------------------------------------------

class UpiProfileQrOut(BaseModel):
    account_id: str
    account_number: str
    account_type: str
    holder_name: str
    upi_id: str
    upi_uri: str


class UpiResolveIn(BaseModel):
    payload: str = Field(min_length=3, max_length=600)


class UpiResolveOut(BaseModel):
    upi_id: str
    account_number: str
    holder_name: str
    account_type: str
    amount_paise: int | None = None
    note: str | None = None


class UpiPayIn(BaseModel):
    source_account_id: str
    upi_id_or_account: str = Field(min_length=3, max_length=600)
    amount_paise: int = Field(gt=0, le=50_000_000)
    note: str = Field(default="", max_length=140)
