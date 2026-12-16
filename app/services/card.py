"""Card service."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.errors import NotFound, ValidationError
from app.models import Account, Card, User, new_id
from app.schemas import CardOut, CardRequestIn


def request_card(
    db: Session,
    *,
    account_id: str,
    card_type: str,
    actor: User,
) -> Card:
    """Request a new card for an account."""

    account = db.get(Account, account_id)
    if account is None:
        raise NotFound("Account not found")

    # Check for existing active card
    existing = db.scalar(
        select(Card).where(
            Card.account_id == account_id,
            Card.card_status.in_(["active", "inactive"]),
        )
    )
    if existing:
        raise ValidationError("An active card already exists for this account")

    # Generate card number (simplified - in production use proper BIN)
    import secrets

    card_number = f"4000{secrets.randbelow(10**12):012d}"

    from app.models import new_id

    card = Card(
        id=new_id(),
        account_id=account_id,
        card_number=card_number,
        card_type=card_type,
        card_status="inactive",
        cvv_hash="placeholder",  # In production, hash the actual CVV
        expiry_month=datetime.now(UTC).month,
        expiry_year=datetime.now(UTC).year + 3,
        daily_limit_paise=50_000_000,  # ₹5,00,000
        created_at=datetime.now(UTC),
    )
    db.add(card)

    append_audit(
        db,
        action="card.requested",
        entity_type="card",
        entity_id=card.id,
        details={
            "account_id": account_id,
            "card_type": card_type,
            "card_number_masked": card_number[-4:],
        },
        actor=actor,
    )

    db.commit()
    db.refresh(card)
    return card


def get_card(db: Session, *, card_id: str) -> Card | None:
    """Get a card by ID."""
    return db.get(Card, card_id)


def get_cards_by_account(db: Session, *, account_id: str) -> list[Card]:
    """Get all cards for an account."""
    return list(
        db.scalars(select(Card).where(Card.account_id == account_id)).all()
    )


def activate_card(
    db: Session,
    *,
    card_id: str,
    pin_hash: str,
    actor: User,
) -> Card:
    """Activate a card with PIN."""

    card = db.get(Card, card_id)
    if card is None:
        raise NotFound("Card not found")

    if card.card_status != "inactive":
        raise ValidationError(f"Cannot activate a card with status {card.card_status}")

    card.card_status = "active"
    card.pin_hash = pin_hash
    card.activated_at = datetime.now(UTC)

    append_audit(
        db,
        action="card.activated",
        entity_type="card",
        entity_id=card_id,
        details={"account_id": card.account_id},
        actor=actor,
    )

    db.commit()
    db.refresh(card)
    return card


def block_card(
    db: Session,
    *,
    card_id: str,
    actor: User,
    reason: str | None = None,
) -> Card:
    """Block a card."""

    card = db.get(Card, card_id)
    if card is None:
        raise NotFound("Card not found")

    card.card_status = "blocked"

    append_audit(
        db,
        action="card.blocked",
        entity_type="card",
        entity_id=card_id,
        details={"account_id": card.account_id, "reason": reason},
        actor=actor,
    )

    db.commit()
    db.refresh(card)
    return card