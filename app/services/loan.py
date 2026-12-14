"""Loan service."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import Loan, LoanRepayment, User, new_id
from app.schemas import LoanApplyIn, LoanDecisionIn, LoanOut, LoanRepaymentOut


def apply_loan(
    db: Session,
    *,
    customer_id: str,
    loan_type: str,
    principal_amount: int,
    interest_rate: float,
    tenure_months: int,
    actor: User,
) -> Loan:
    """Create a new loan application."""

    from app.services.interest import compute_emi

    emi = compute_emi(principal_amount, interest_rate, tenure_months)

    loan = Loan(
        id=new_id(),
        customer_id=customer_id,
        loan_number=f"LN{datetime.now(UTC).strftime('%Y%m%d')}{new_id()[:8]}",
        loan_type=loan_type,
        principal_amount=principal_amount,
        interest_rate=interest_rate,
        tenure_months=tenure_months,
        outstanding_principal=principal_amount,
        status="pending",
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    db.add(loan)
    db.flush()

    # Generate repayment schedule
    start_date = date.today()
    for i in range(tenure_months):
        due_date = start_date + timedelta(days=30 * i)
        repayment = LoanRepayment(
            id=new_id(),
            loan_id=loan.id,
            installment_number=i + 1,
            principal_component=int(emi * 0.6),  # simplified split
            interest_component=int(emi * 0.4),
            total_amount=emi,
            due_date=due_date,
            payment_status="pending",
            created_at=datetime.now(UTC),
        )
        db.add(repayment)

    append_audit(
        db,
        action="loan.applied",
        entity_type="loan",
        entity_id=loan.id,
        details={
            "customer_id": customer_id,
            "loan_type": loan_type,
            "principal_amount": principal_amount,
            "emi": emi,
        },
        actor=actor,
    )

    db.commit()
    db.refresh(loan)
    return loan


def get_loan(db: Session, *, loan_id: str) -> Loan | None:
    """Get a loan by ID."""
    return db.get(Loan, loan_id)


def get_loans_by_customer(db: Session, *, customer_id: str) -> list[Loan]:
    """Get all loans for a customer."""
    return list(
        db.scalars(select(Loan).where(Loan.customer_id == customer_id)).all()
    )


def get_all_loans(db: Session) -> list[Loan]:
    """Get all loans (staff only)."""
    return list(db.scalars(select(Loan)).all())


def decide_loan(
    db: Session,
    *,
    loan_id: str,
    decision: str,
    approver: User,
    reason: str | None = None,
) -> Loan:
    """Approve or reject a loan application."""

    loan = db.get(Loan, loan_id)
    if loan is None:
        from app.errors import NotFound

        raise NotFound("Loan not found")

    if loan.status != "pending":
        from app.errors import ValidationError

        raise ValidationError(f"Cannot decide a loan with status {loan.status}")

    loan.status = "approved" if decision == "approve" else "rejected"
    loan.approved_by = approver.id
    loan.approved_at = datetime.now(UTC)
    loan.updated_at = datetime.now(UTC)

    if decision == "approve":
        loan.disbursed_at = datetime.now(UTC)
        loan.status = "disbursed"

    append_audit(
        db,
        action=f"loan.{decision}d",
        entity_type="loan",
        entity_id=loan.id,
        details={
            "customer_id": loan.customer_id,
            "decision": decision,
            "reason": reason,
            "approver": approver.id,
        },
        actor=approver,
    )

    db.commit()
    db.refresh(loan)
    return loan


def get_repayments_by_loan(db: Session, *, loan_id: str) -> list[LoanRepayment]:
    """Get all repayments for a loan."""
    return list(
        db.scalars(
            select(LoanRepayment)
            .where(LoanRepayment.loan_id == loan_id)
            .order_by(LoanRepayment.installment_number)
        ).all()
    )


def repay_loan_installment(
    db: Session,
    *,
    loan_id: str,
    installment_number: int,
    actor: User,
    transaction_id: str | None = None,
) -> LoanRepayment:
    """Record a loan repayment."""

    repayment = db.scalar(
        select(LoanRepayment).where(
            LoanRepayment.loan_id == loan_id,
            LoanRepayment.installment_number == installment_number,
        )
    )
    if repayment is None:
        from app.errors import NotFound

        raise NotFound("Repayment installment not found")

    if repayment.payment_status == "paid":
        from app.errors import ValidationError

        raise ValidationError("Installment already paid")

    repayment.payment_status = "paid"
    repayment.paid_date = datetime.now(UTC).date()
    repayment.transaction_id = transaction_id

    # Reduce outstanding principal
    loan = db.get(Loan, loan_id)
    if loan:
        loan.outstanding_principal = max(0, loan.outstanding_principal - repayment.principal_component)
        if loan.outstanding_principal == 0:
            loan.status = "closed"
        loan.updated_at = datetime.now(UTC)

    append_audit(
        db,
        action="loan.repaid",
        entity_type="loan_repayment",
        entity_id=repayment.id,
        details={
            "loan_id": loan_id,
            "installment_number": installment_number,
            "amount": repayment.total_amount,
        },
        actor=actor,
    )

    db.commit()
    db.refresh(repayment)
    return repayment