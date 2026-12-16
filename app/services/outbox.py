"""Transactional outbox helpers.

Events are written in the same DB transaction as the business change and can be
delivered by a worker later (notifications, search indexing, audit anchoring).
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import OutboxEvent


def enqueue_event(
    db: Session,
    *,
    topic: str,
    aggregate_type: str,
    aggregate_id: str | None,
    payload: dict,
) -> OutboxEvent:
    event = OutboxEvent(
        topic=topic,
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        payload=payload,
    )
    db.add(event)
    db.flush()
    return event


def process_outbox_once(db: Session, *, limit: int = 50) -> int:
    """Demo dispatcher. Marks due pending events as sent.

    Production should replace this with real delivery handlers per topic and
    retries/backoff/DLQ.
    """
    now = datetime.now(UTC)
    rows = list(
        db.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.status == "pending", OutboxEvent.available_at <= now)
            .order_by(OutboxEvent.created_at.asc())
            .limit(limit)
        ).all()
    )
    for row in rows:
        row.status = "sent"
        row.attempts += 1
        row.processed_at = now
        row.last_error = None
    db.commit()
    return len(rows)
