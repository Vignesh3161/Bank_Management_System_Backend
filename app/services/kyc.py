"""KYC (Know Your Customer) service."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Iterator

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.db import SessionLocal
from app.deps import get_current_user
from app.errors import NotFound, ValidationError
from app.models import KycDocument, KycRecord, User, new_id
from app.schemas import KycDocumentOut, KycRecordOut, KycSubmitIn


def submit_kyc(
    db: Session,
    *,
    customer_id: str,
    verification_type: str,
    document_type: str,
    document_number: str | None,
    storage_reference: str,
    actor: User,
) -> KycRecord:
    """Submit a KYC record with document."""

    # Verify customer (user) exists
    customer = db.get(User, customer_id)
    if customer is None:
        raise NotFound("Customer not found")

    # Create KYC record
    kyc_record = KycRecord(
        id=new_id(),
        customer_id=customer_id,
        verification_type=verification_type,
        status="DOCUMENT_SUBMITTED",
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    db.add(kyc_record)
    db.flush()

    # Create KYC document
    kyc_doc = KycDocument(
        id=new_id(),
        customer_id=customer_id,
        document_type=document_type,
        document_number=document_number,
        storage_reference=storage_reference,
        verification_status="PENDING",
        uploaded_at=datetime.now(UTC),
    )
    db.add(kyc_doc)

    # Update customer KYC status
    customer.kyc_status = "DOCUMENT_SUBMITTED"

    append_audit(
        db,
        action="kyc.submitted",
        entity_type="kyc_record",
        entity_id=kyc_record.id,
        details={
            "customer_id": customer_id,
            "verification_type": verification_type,
            "document_type": document_type,
        },
        actor=actor,
    )

    db.commit()
    db.refresh(kyc_record)
    return kyc_record


def get_kyc_record(db: Session, *, kyc_id: str) -> KycRecord | None:
    """Get a KYC record by ID."""
    return db.get(KycRecord, kyc_id)


def get_kyc_by_customer(db: Session, *, customer_id: str) -> list[KycRecord]:
    """Get all KYC records for a customer."""
    return list(
        db.scalars(
            select(KycRecord)
            .where(KycRecord.customer_id == customer_id)
            .order_by(KycRecord.created_at.desc())
        ).all()
    )


def list_kyc_records(db: Session, *, status: str | None = None) -> list[dict]:
    """List customer KYC records joined with customer identity for compliance/admin review."""
    stmt = (
        select(KycRecord, User.full_name, User.email)
        .outerjoin(User, KycRecord.customer_id == User.id)
        .order_by(KycRecord.created_at.desc())
    )
    if status and status.lower() != "all":
        norm = status.upper()
        if norm == "PENDING":
            stmt = stmt.where(KycRecord.status.in_(("PENDING", "DOCUMENT_SUBMITTED", "UNDER_REVIEW")))
        else:
            stmt = stmt.where(KycRecord.status == norm)

    rows = db.execute(stmt).all()
    results: list[dict] = []
    for record, full_name, email in rows:
        data = KycRecordOut.model_validate(record).model_dump()
        data["customer_name"] = full_name
        data["customer_email"] = email
        results.append(data)
    return results


def review_kyc(
    db: Session,
    *,
    kyc_id: str,
    status: str,
    reviewer: User,
    rejection_reason: str | None = None,
    risk_score: int | None = None,
) -> KycRecord:
    """Review and approve/reject a KYC record (officer action)."""

    kyc = db.get(KycRecord, kyc_id)
    if kyc is None:
        raise NotFound("KYC record not found")

    if kyc.status not in ("PENDING", "DOCUMENT_SUBMITTED", "UNDER_REVIEW"):
        raise ValidationError(f"Cannot review a KYC record with status {kyc.status}")

    kyc.status = status
    kyc.reviewed_by = reviewer.id
    kyc.reviewed_at = datetime.now(UTC)
    kyc.rejection_reason = rejection_reason
    kyc.risk_score = risk_score
    kyc.updated_at = datetime.now(UTC)

    # Update customer (user) KYC status
    user_row = db.get(User, kyc.customer_id)
    if user_row:
        # Users don't have kyc_status field in this model, skip
        pass

    # Review associated documents
    docs = list(
        db.scalars(
            select(KycDocument).where(KycDocument.customer_id == kyc.customer_id)
        ).all()
    )
    for doc in docs:
        doc.verification_status = status.lower()
        doc.verified_at = datetime.now(UTC)
        doc.verified_by = reviewer.id

    append_audit(
        db,
        action=f"kyc.{status.lower()}",
        entity_type="kyc_record",
        entity_id=kyc_id,
        details={
            "customer_id": kyc.customer_id,
            "reviewed_by": reviewer.id,
            "risk_score": risk_score,
            "rejection_reason": rejection_reason,
        },
        actor=reviewer,
    )

    db.commit()
    db.refresh(kyc)
    return kyc


def get_kyc_document_out(db: Session, *, doc_id: str) -> KycDocumentOut | None:
    """Get a KYC document by ID."""
    doc = db.get(KycDocument, doc_id)
    if doc is None:
        return None
    return KycDocumentOut.model_validate(doc)