"""Customer payee management."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.db import get_db
from app.deps import require_roles
from app.errors import Conflict, NotFound
from app.models import Payee, User
from app.schemas import PayeeIn, PayeeOut

router = APIRouter(prefix="/payees", tags=["payees"])


@router.get("", response_model=list[PayeeOut])
def list_payees(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("customer")),
) -> list[Payee]:
    return list(db.scalars(select(Payee).where(Payee.user_id == user.id).order_by(Payee.created_at.desc())).all())


@router.post("", response_model=PayeeOut, status_code=201)
def add_payee(
    body: PayeeIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("customer")),
) -> Payee:
    existing = db.scalar(
        select(Payee).where(Payee.user_id == user.id, Payee.account_number == body.account_number)
    )
    if existing is not None:
        raise Conflict("This payee already exists")
    payee = Payee(
        user_id=user.id,
        name=body.name,
        account_number=body.account_number,
        ifsc=body.ifsc,
        bank_name=body.bank_name,
    )
    db.add(payee)
    db.flush()
    append_audit(
        db,
        action="payee.added",
        entity_type="payee",
        entity_id=payee.id,
        details={"account_number": body.account_number},
        actor=user,
    )
    db.commit()
    return payee


@router.delete("/{payee_id}", status_code=204)
def delete_payee(
    payee_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("customer")),
) -> Response:
    payee = db.get(Payee, payee_id)
    if payee is None or payee.user_id != user.id:
        raise NotFound("Payee not found")
    append_audit(
        db,
        action="payee.removed",
        entity_type="payee",
        entity_id=payee.id,
        details={"account_number": payee.account_number},
        actor=user,
    )
    db.delete(payee)
    db.commit()
    return Response(status_code=204)
