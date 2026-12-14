"""Card endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user
from app.errors import Forbidden, NotFound
from app.models import Account, User
from app.schemas import CardOut, CardRequestIn
from app.services.accounts import can_view_account, visible_accounts
from app.services.card import (
    activate_card,
    block_card,
    get_card,
    get_cards_by_account,
    request_card,
)

router = APIRouter(prefix="/cards", tags=["cards"])


def _require_card_access(db: Session, user: User, account_id: str) -> None:
    account = db.get(Account, account_id)
    if account is None or not can_view_account(user, account):
        raise Forbidden("You do not have access to this card's account")


@router.post("/request", response_model=CardOut, status_code=201)
def request_card_endpoint(
    body: CardRequestIn,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> CardOut:
    """Request a new card."""

    # Verify account ownership
    from app.models import Account

    account = db.get(Account, body.account_id)
    if account is None:
        raise NotFound("Account not found")
    if user.role == "customer" and account.user_id != user.id:
        from app.errors import Forbidden

        raise Forbidden("Cannot request a card for another customer's account")

    card = request_card(
        db,
        account_id=body.account_id,
        card_type=body.card_type,
        actor=user,
    )
    return CardOut.model_validate(card)


@router.get("/me", response_model=list[CardOut])
def get_my_cards(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[CardOut]:
    """Get cards scoped to the caller's visible accounts."""
    cards = []
    for acc in visible_accounts(db, user):
        cards.extend(get_cards_by_account(db, account_id=acc.id))
    return [CardOut.model_validate(c) for c in cards]


@router.get("/{card_id}", response_model=CardOut)
def get_card_endpoint(
    card_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> CardOut:
    """Get a specific card."""
    card = get_card(db, card_id=card_id)
    if card is None:
        raise NotFound("Card not found")
    _require_card_access(db, user, card.account_id)
    return CardOut.model_validate(card)


@router.post("/{card_id}/activate", response_model=CardOut)
def activate_card_endpoint(
    card_id: str,
    pin: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> CardOut:
    """Activate a card with PIN."""
    card = get_card(db, card_id=card_id)
    if card is None:
        raise NotFound("Card not found")
    _require_card_access(db, user, card.account_id)

    # Simple PIN hash (in production use Argon2id)
    import hashlib

    pin_hash = hashlib.sha256(pin.encode()).hexdigest()

    card = activate_card(
        db,
        card_id=card_id,
        pin_hash=pin_hash,
        actor=user,
    )
    return CardOut.model_validate(card)


@router.post("/{card_id}/block", response_model=CardOut)
def block_card_endpoint(
    card_id: str,
    reason: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> CardOut:
    """Block a card."""
    card = get_card(db, card_id=card_id)
    if card is None:
        raise NotFound("Card not found")
    _require_card_access(db, user, card.account_id)
    card = block_card(
        db,
        card_id=card_id,
        actor=user,
        reason=reason,
    )
    return CardOut.model_validate(card)