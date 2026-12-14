"""KYC endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, require_roles
from app.errors import NotFound
from app.models import User
from app.schemas import KycDocumentOut, KycRecordOut, KycSubmitIn
from app.services.kyc import (
    get_kyc_by_customer,
    get_kyc_document_out,
    get_kyc_record,
    list_kyc_records,
    review_kyc,
    submit_kyc,
)

router = APIRouter(prefix="/kyc", tags=["kyc"])


@router.post("/submit", response_model=KycRecordOut, status_code=201)
def submit_kyc_endpoint(
    verification_type: str = Form(...),
    document_type: str = Form(...),
    document_number: str | None = Form(None),
    file: UploadFile | None = File(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> KycRecordOut:
    """Submit KYC documents for verification."""

    # In a real implementation, the file would be uploaded to object storage
    # and storage_reference would be the encrypted reference.
    storage_reference = (
        f"encrypted://kyc/{user.id}/{file.filename}" if file else "pending-upload"
    )

    record = submit_kyc(
        db,
        customer_id=user.id,
        verification_type=verification_type,
        document_type=document_type,
        document_number=document_number,
        storage_reference=storage_reference,
        actor=user,
    )
    return KycRecordOut.model_validate(record)


@router.get("", response_model=list[KycRecordOut])
def list_kyc_queue(
    status: str = Query(default="pending"),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("kyc_officer", "compliance", "admin")),
) -> list[dict]:
    """List customer KYC submissions for compliance/admin review."""
    return list_kyc_records(db, status=status)


@router.get("/me", response_model=list[KycRecordOut])
def get_my_kyc(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[KycRecordOut]:
    """Get current user's KYC records."""
    records = get_kyc_by_customer(db, customer_id=user.id)
    return [KycRecordOut.model_validate(r) for r in records]


@router.get("/{kyc_id}", response_model=KycRecordOut)
def get_kyc(
    kyc_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> KycRecordOut:
    """Get a specific KYC record."""
    record = get_kyc_record(db, kyc_id=kyc_id)
    if record is None:
        raise NotFound("KYC record not found")
    # Customers can only view their own; staff can view any
    if user.role == "customer" and record.customer_id != user.id:
        from app.errors import Forbidden

        raise Forbidden("Cannot view another customer's KYC record")
    return KycRecordOut.model_validate(record)


@router.get("/{kyc_id}/document/{doc_id}", response_model=KycDocumentOut)
def get_kyc_document(
    kyc_id: str,
    doc_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> KycDocumentOut:
    """Get a KYC document."""
    doc = get_kyc_document_out(db, doc_id=doc_id)
    if doc is None:
        raise NotFound("KYC document not found")
    return doc


@router.post("/{kyc_id}/review", response_model=KycRecordOut)
def review_kyc_endpoint(
    kyc_id: str,
    status: str,
    rejection_reason: str | None = None,
    risk_score: int | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("kyc_officer", "compliance", "admin")),
) -> KycRecordOut:
    """Review a KYC record (officer/compliance/admin only)."""
    record = review_kyc(
        db,
        kyc_id=kyc_id,
        status=status,
        reviewer=user,
        rejection_reason=rejection_reason,
        risk_score=risk_score,
    )
    return KycRecordOut.model_validate(record)