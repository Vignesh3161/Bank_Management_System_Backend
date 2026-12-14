"""Dynamic profile-based UPI QR generation, resolution, and scan-and-pay endpoints."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlencode, urlparse

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_roles
from app.errors import Conflict, NotFound, ValidationError
from app.models import Account, LedgerTransaction, User
from app.schemas import TransferOut, UpiPayIn, UpiProfileQrOut, UpiResolveIn, UpiResolveOut
from app.services.accounts import visible_accounts
from app.services.ledger import create_transfer

router = APIRouter(prefix="/upi", tags=["upi"])


def _handle_prefix(user: User) -> str:
    local = (user.email.split("@", 1)[0] if user.email else user.full_name).lower()
    cleaned = re.sub(r"[^a-z0-9]+", "", local)
    return cleaned or "user"


def build_upi_id(user: User, account: Account) -> str:
    return f"{_handle_prefix(user)}.{account.number[-4:]}@dbi"


def build_upi_uri(
    *,
    upi_id: str,
    holder_name: str,
    amount_paise: int | None = None,
    note: str | None = None,
) -> str:
    params: dict[str, str] = {
        "pa": upi_id,
        "pn": holder_name,
        "cu": "INR",
    }
    if amount_paise is not None and amount_paise > 0:
        params["am"] = f"{amount_paise / 100:.2f}"
    if note and note.strip():
        params["tn"] = note.strip()[:80]
    return f"upi://pay?{urlencode(params)}"


def _resolve_target(db: Session, raw_payload: str) -> tuple[Account, str, int | None, str | None]:
    text = raw_payload.strip()
    amount_paise: int | None = None
    note: str | None = None
    handle_or_acc = text

    if text.lower().startswith("upi://"):
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
        pa = (qs.get("pa") or [""])[0].strip()
        if not pa:
            raise ValidationError("QR payload does not contain a payee UPI ID")
        handle_or_acc = pa
        raw_am = (qs.get("am") or [""])[0].strip()
        if raw_am:
            try:
                am_val = round(float(raw_am) * 100)
                if am_val > 0:
                    amount_paise = am_val
            except ValueError:
                pass
        raw_tn = (qs.get("tn") or [""])[0].strip()
        if raw_tn:
            note = raw_tn[:140]

    # Case 1: numeric account number
    if re.fullmatch(r"\d{8,24}", handle_or_acc):
        acc = db.scalar(
            select(Account).where(Account.number == handle_or_acc, Account.is_internal.is_(False))
        )
        if acc is None:
            raise NotFound("Recipient account not found")
        if acc.status != "active":
            raise Conflict("Recipient account is not active")
        owner = db.get(User, acc.user_id) if acc.user_id else None
        upi_id = build_upi_id(owner, acc) if owner else f"acct.{acc.number[-4:]}@dbi"
        return acc, upi_id, amount_paise, note

    # Case 2: profile-derived VPA (<prefix>.<last4>@dbi or <prefix>@dbi)
    match = re.fullmatch(r"([a-z0-9._-]+)@([a-z0-9.-]+)", handle_or_acc.lower())
    if not match:
        raise ValidationError("Enter a valid UPI ID (e.g. name.8901@dbi), UPI QR URI, or account number")

    local_part = match.group(1)
    suffix_last4: str | None = None
    prefix = local_part
    if "." in local_part:
        maybe_prefix, maybe_last4 = local_part.rsplit(".", 1)
        if re.fullmatch(r"\d{4}", maybe_last4):
            prefix = maybe_prefix
            suffix_last4 = maybe_last4

    candidates = db.execute(
        select(Account, User)
        .join(User, Account.user_id == User.id)
        .where(Account.is_internal.is_(False), User.status == "active")
        .order_by(Account.number)
    ).all()

    matched_acc: Account | None = None
    matched_owner: User | None = None
    for acc, owner in candidates:
        if _handle_prefix(owner) != prefix:
            continue
        if suffix_last4 and acc.number[-4:] != suffix_last4:
            continue
        matched_acc = acc
        matched_owner = owner
        break

    if matched_acc is None or matched_owner is None:
        raise NotFound("No active account matches that UPI ID")
    if matched_acc.status != "active":
        raise Conflict("Recipient account is not active")

    return matched_acc, build_upi_id(matched_owner, matched_acc), amount_paise, note


@router.get("/my-qr", response_model=list[UpiProfileQrOut])
def get_my_upi_qr(
    account_id: str | None = Query(default=None),
    amount_paise: int | None = Query(default=None, gt=0, le=50_000_000),
    note: str | None = Query(default=None, max_length=80),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("customer")),
) -> list[UpiProfileQrOut]:
    """Generate dynamic profile-based UPI IDs and payment QR URIs for customer accounts."""
    accounts = [a for a in visible_accounts(db, user) if a.status == "active"]
    if account_id:
        accounts = [a for a in accounts if a.id == account_id]
        if not accounts:
            raise NotFound("Active customer account not found")
    return [
        UpiProfileQrOut(
            account_id=acc.id,
            account_number=acc.number,
            account_type=acc.account_type,
            holder_name=acc.holder_name,
            upi_id=build_upi_id(user, acc),
            upi_uri=build_upi_uri(
                upi_id=build_upi_id(user, acc),
                holder_name=acc.holder_name,
                amount_paise=amount_paise,
                note=note,
            ),
        )
        for acc in accounts
    ]


@router.post("/resolve", response_model=UpiResolveOut)
def resolve_upi_qr(
    body: UpiResolveIn,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("customer")),
) -> UpiResolveOut:
    """Parse a scanned UPI QR URI or UPI ID and return verified recipient details."""
    account, upi_id, amount_paise, note = _resolve_target(db, body.payload)
    return UpiResolveOut(
        upi_id=upi_id,
        account_number=account.number,
        holder_name=account.holder_name,
        account_type=account.account_type,
        amount_paise=amount_paise,
        note=note,
    )


@router.post("/pay", response_model=TransferOut, status_code=201)
def pay_upi_qr(
    body: UpiPayIn,
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=8, max_length=100),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("customer")),
) -> TransferOut:
    """Execute a Scan & Pay UPI transaction via the double-entry ledger engine."""
    dest_account, upi_id, _, qr_note = _resolve_target(db, body.upi_id_or_account)
    user_note = body.note.strip() or (qr_note or "")
    narration = (
        f"UPI QR · {dest_account.holder_name} ({upi_id}) · {user_note}".strip(" ·")
        if user_note
        else f"UPI QR · {dest_account.holder_name} ({upi_id})"
    )[:240]

    result = create_transfer(
        db,
        user=user,
        source_account_id=body.source_account_id,
        destination_account_number=dest_account.number,
        amount_paise=body.amount_paise,
        narration=narration,
        idempotency_key=idempotency_key,
        kind="upi_qr",
        channel_details={"channel": "upi_qr", "upi_id": upi_id},
    )
    txn = db.get(LedgerTransaction, result.transaction_id)
    assert txn is not None
    return TransferOut(
        transaction_id=result.transaction_id,
        status=result.status,
        risk_score=result.risk_score,
        action=result.action,
        top_factors=result.top_factors,
        requires_otp=result.status == "pending_otp",
        approval_id=result.approval_id,
        message=result.message,
    )
