"""Audit trail: list, search and hash-chain verification."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app.audit import append_audit, verify_chain
from app.db import get_db
from app.deps import require_roles
from app.models import AuditLog, User
from app.schemas import AuditOut, VerifyOut

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=list[AuditOut])
def list_audit(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None, max_length=80),
    actor_role: str | None = Query(default=None, max_length=24),
    entity_type: str | None = Query(default=None, max_length=60),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("auditor", "admin", "compliance", "manager")),
) -> list[AuditLog]:
    query = select(AuditLog).order_by(AuditLog.id.desc())
    if action:
        query = query.where(AuditLog.action.like(f"{action}%"))
    if actor_role:
        query = query.where(AuditLog.actor_role == actor_role)
    if entity_type:
        query = query.where(AuditLog.entity_type == entity_type)
    if since is not None:
        query = query.where(AuditLog.occurred_at >= since)
    if until is not None:
        query = query.where(AuditLog.occurred_at <= until)
    query = query.offset(offset).limit(limit)
    return list(db.scalars(query).all())


@router.get("/verify", response_model=VerifyOut)
def verify(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("auditor", "admin")),
) -> VerifyOut:
    result = verify_chain(db)
    append_audit(
        db,
        action="audit.chain_verified",
        entity_type="audit_log",
        entity_id=None,
        details={"ok": result["ok"], "checked": result["checked"], "first_bad_id": result["first_bad_id"]},
        actor=user,
    )
    db.commit()
    return VerifyOut(**result)


@router.get("/search", response_model=list[AuditOut])
def search_audit(
    q: str = Query(min_length=2, max_length=120),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("auditor", "admin", "compliance", "manager")),
) -> list[AuditLog]:
    pattern = f"%{q.lower()}%"
    query = (
        select(AuditLog)
        .where(
            or_(
                func.lower(AuditLog.action).like(pattern),
                func.lower(AuditLog.entity_type).like(pattern),
                func.lower(cast(AuditLog.details, String)).like(pattern),
            )
        )
        .order_by(AuditLog.id.desc())
        .limit(limit)
    )
    return list(db.scalars(query).all())
