"""Loan endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, require_roles
from app.errors import NotFound
from app.models import User
from app.schemas import (
    LoanApplyIn,
    LoanDecisionIn,
    LoanOut,
    LoanRepaymentOut,
)
from app.services.interest import compute_emi
from app.services.loan import (
    apply_loan,
    decide_loan,
    get_all_loans,
    get_loan,
    get_loans_by_customer,
    get_repayments_by_loan,
    repay_loan_installment,
)

router = APIRouter(prefix="/loans", tags=["loans"])


@router.post("/apply", response_model=LoanOut, status_code=201)
def apply_loan_endpoint(
    body: LoanApplyIn,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> LoanOut:
    """Apply for a loan."""

    emi = compute_emi(body.principal_amount, body.interest_rate, body.tenure_months)

    loan = apply_loan(
        db,
        customer_id=user.id,
        loan_type=body.loan_type,
        principal_amount=body.principal_amount,
        interest_rate=body.interest_rate,
        tenure_months=body.tenure_months,
        actor=user,
    )
    result = LoanOut.model_validate(loan)
    # Attach EMI info via details (not in schema, but returned in audit)
    return result


@router.get("/me", response_model=list[LoanOut])
def get_my_loans(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[LoanOut]:
    """Get current user's loans."""
    loans = get_loans_by_customer(db, customer_id=user.id)
    return [LoanOut.model_validate(l) for l in loans]


@router.get("/{loan_id}", response_model=LoanOut)
def get_loan_endpoint(
    loan_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> LoanOut:
    """Get a specific loan."""
    loan = get_loan(db, loan_id=loan_id)
    if loan is None:
        raise NotFound("Loan not found")
    if user.role == "customer" and loan.customer_id != user.id:
        from app.errors import Forbidden

        raise Forbidden("Cannot view another customer's loan")
    return LoanOut.model_validate(loan)


@router.get("", response_model=list[LoanOut])
def list_all_loans(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("loan_officer", "manager", "compliance", "admin")),
) -> list[LoanOut]:
    """List all loans (staff only)."""
    loans = get_all_loans(db)
    return [LoanOut.model_validate(l) for l in loans]


@router.post("/{loan_id}/decide", response_model=LoanOut)
def decide_loan_endpoint(
    loan_id: str,
    body: LoanDecisionIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("loan_officer", "manager", "admin")),
) -> LoanOut:
    """Approve or reject a loan (staff only)."""
    loan = decide_loan(
        db,
        loan_id=loan_id,
        decision=body.decision,
        approver=user,
        reason=body.reason,
    )
    return LoanOut.model_validate(loan)


@router.get("/{loan_id}/repayments", response_model=list[LoanRepaymentOut])
def get_loan_repayments(
    loan_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[LoanRepaymentOut]:
    """Get repayment schedule for a loan."""
    loan = get_loan(db, loan_id=loan_id)
    if loan is None:
        raise NotFound("Loan not found")
    if user.role == "customer" and loan.customer_id != user.id:
        from app.errors import Forbidden

        raise Forbidden("Cannot view another customer's loan repayments")
    repayments = get_repayments_by_loan(db, loan_id=loan_id)
    return [LoanRepaymentOut.model_validate(r) for r in repayments]


@router.post("/{loan_id}/repay/{installment_number}", response_model=LoanRepaymentOut)
def repay_installment(
    loan_id: str,
    installment_number: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> LoanRepaymentOut:
    """Repay a loan installment."""
    loan = get_loan(db, loan_id=loan_id)
    if loan is None:
        raise NotFound("Loan not found")
    if user.role == "customer" and loan.customer_id != user.id:
        from app.errors import Forbidden

        raise Forbidden("Cannot repay another customer's loan")

    repayment = repay_loan_installment(
        db, loan_id=loan_id, installment_number=installment_number, actor=user
    )
    return LoanRepaymentOut.model_validate(repayment)