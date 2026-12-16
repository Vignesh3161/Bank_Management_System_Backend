"""Operational endpoints (admin/internal)."""

from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit, verify_chain
from app.config import validate_runtime_config
from app.db import get_db
from app.deps import require_roles
from app.models import AuditAnchor, EodRun, OutboxEvent, User
from app.schemas import (
    AuditAnchorOut,
    ConfigIssueOut,
    EodRunOut,
    MessageOut,
    OutboxEventOut,
    ReconciliationOut,
)
from app.services.outbox import enqueue_event, process_outbox_once
from app.services.reconciliation import compute_reconciliation, list_eod_runs, run_eod

router = APIRouter(prefix="/ops", tags=["ops"])


@router.get("/config", response_model=list[ConfigIssueOut])
def config_status(_: User = Depends(require_roles("admin"))) -> list[ConfigIssueOut]:
    issues = validate_runtime_config()
    return [ConfigIssueOut(level=i.level, message=i.message) for i in issues]


@router.get("/outbox", response_model=list[OutboxEventOut])
def list_outbox(
    status: str = Query(default="pending"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin")),
) -> list[OutboxEvent]:
    query = select(OutboxEvent)
    if status != "all":
        query = query.where(OutboxEvent.status == status)
    return list(db.scalars(query.order_by(OutboxEvent.created_at.desc()).limit(limit)).all())


@router.post("/outbox/process", response_model=MessageOut)
def process_outbox(
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> MessageOut:
    """Demo/ops dispatcher: marks pending outbox events as sent.

    Production should run a dedicated worker with real providers (email/SMS/KMS/WORM/etc.).
    """
    # process_outbox_once commits its own transaction.
    count = process_outbox_once(db, limit=limit)
    append_audit(db, action="ops.outbox_processed", entity_type="outbox", entity_id=None, details={"count": count, "limit": limit}, actor=user)
    db.commit()
    return MessageOut(message=f"Processed {count} outbox event(s)")


@router.post("/audit/anchor", response_model=MessageOut)
def anchor_audit_head(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> MessageOut:
    """Record the current audit-chain head as an anchor + outbox event.

    In production this should be signed and written to external immutable storage (WORM/KMS).
    """
    result = verify_chain(db)
    if not result.get("ok"):
        return MessageOut(message="Audit chain verification failed; anchor not created")
    anchor = AuditAnchor(
        head_hash=str(result.get("head")),
        record_count=int(result.get("checked") or 0),
        note="manual anchor request",
        created_by=user.id,
    )
    db.add(anchor)
    db.flush()
    enqueue_event(
        db,
        topic="audit.anchor_requested",
        aggregate_type="audit_log",
        aggregate_id=anchor.id,
        payload={"anchor_id": anchor.id, "head": anchor.head_hash, "checked": anchor.record_count},
    )
    append_audit(db, action="ops.audit_anchor_created", entity_type="audit_anchor", entity_id=anchor.id, details={"head": anchor.head_hash, "checked": anchor.record_count}, actor=user)
    db.commit()
    return MessageOut(message=f"Audit anchor recorded for head {anchor.head_hash[:12]}… ({anchor.record_count} records)")


@router.get("/audit/anchors", response_model=list[AuditAnchorOut])
def list_audit_anchors(
    limit: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin")),
) -> list[AuditAnchor]:
    return list(db.scalars(select(AuditAnchor).order_by(AuditAnchor.created_at.desc()).limit(limit)).all())

@router.get("/reconciliation", response_model=ReconciliationOut)
def reconciliation(
    business_date: date | None = Query(default=None),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "compliance", "auditor")),
) -> dict:
    return compute_reconciliation(db, business_date)


@router.post("/eod/run", response_model=EodRunOut, status_code=201)
def create_eod_run(
    business_date: date | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "compliance")),
) -> EodRun:
    return run_eod(db, user=user, business_date=business_date)


@router.get("/eod/runs", response_model=list[EodRunOut])
def eod_runs(
    limit: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("admin", "compliance", "auditor")),
) -> list[EodRun]:
    return list_eod_runs(db, limit=limit)
