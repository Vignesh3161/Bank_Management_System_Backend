"""Tamper-evident, hash-chained audit trail.

Each row stores a canonical payload and:
    row_hash = sha256(prev_hash || payload)

Verification recomputes the canonical payload from the row's columns (so editing
any field is detected), checks that it matches the stored payload, and checks the
chain linkage. The chain head should be anchored externally (see docs).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.config import AUDIT_GENESIS_HASH
from app.context import current_client_ip, current_request_id
from app.models import AuditLog, User
from app.services.semantic import index_audit_row

_PG_ADVISORY_LOCK_KEY = 918_273_645


def canonical_json(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _norm_dt(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def record_from_row(row: AuditLog) -> dict:
    return {
        "occurred_at": _norm_dt(row.occurred_at),
        "actor_id": row.actor_id,
        "actor_role": row.actor_role,
        "action": row.action,
        "entity_type": row.entity_type,
        "entity_id": row.entity_id,
        "ip": row.ip,
        "request_id": row.request_id,
        "details": row.details,
    }


def append_audit(
    db: Session,
    *,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    details: dict | None = None,
    actor: User | None = None,
    actor_role: str | None = None,
    ip: str | None = None,
) -> str:
    """Append one audit row and return its hash.

    Callers must commit the surrounding transaction. On PostgreSQL an advisory
    lock serialises chain extension so it cannot fork under concurrency.
    """
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _PG_ADVISORY_LOCK_KEY})

    last = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
    prev_hash = last.row_hash if last else AUDIT_GENESIS_HASH

    occurred_at = datetime.now(UTC)
    record = {
        "occurred_at": _norm_dt(occurred_at),
        "actor_id": actor.id if actor else None,
        "actor_role": actor_role or (actor.role if actor else "system"),
        "action": action,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "ip": ip if ip is not None else current_client_ip(),
        "request_id": current_request_id(),
        "details": details or {},
    }
    payload = canonical_json(record)
    row_hash = hashlib.sha256((prev_hash + payload).encode()).hexdigest()

    row = AuditLog(
        occurred_at=occurred_at,
        actor_id=record["actor_id"],
        actor_role=record["actor_role"],
        action=record["action"],
        entity_type=record["entity_type"],
        entity_id=record["entity_id"],
        ip=record["ip"],
        request_id=record["request_id"],
        details=record["details"],
        payload=payload,
        prev_hash=prev_hash,
        row_hash=row_hash,
    )
    db.add(row)
    db.flush()
    try:
        index_audit_row(db, row)
    except Exception:
        # Search indexing is best-effort; the audit chain remains the source of truth.
        pass
    return row_hash


def verify_chain(db: Session) -> dict:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    prev = AUDIT_GENESIS_HASH
    for row in rows:
        if row.prev_hash != prev:
            return {"ok": False, "checked": len(rows), "head": prev, "first_bad_id": row.id,
                    "reason": "prev_hash does not match the previous row"}
        rebuilt = canonical_json(record_from_row(row))
        if rebuilt != row.payload:
            return {"ok": False, "checked": len(rows), "head": prev, "first_bad_id": row.id,
                    "reason": "row fields do not match the signed payload"}
        expected = hashlib.sha256((row.prev_hash + row.payload).encode()).hexdigest()
        if expected != row.row_hash:
            return {"ok": False, "checked": len(rows), "head": prev, "first_bad_id": row.id,
                    "reason": "row_hash mismatch"}
        prev = row.row_hash
    return {"ok": True, "checked": len(rows), "head": prev, "first_bad_id": None, "reason": None}
