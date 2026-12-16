"""Admin: user and role management."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.db import get_db
from app.deps import require_roles
from app.errors import Forbidden, NotFound
from app.models import LoginThrottle, User
from app.schemas import MessageOut, RoleUpdateIn, SessionOut, UserOut, UserStatusIn
from app.services.auth import active_sessions, revoke_user_sessions

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> list[User]:
    return list(db.scalars(select(User).order_by(User.created_at)).all())


@router.patch("/users/{user_id}/role", response_model=UserOut)
def update_role(
    user_id: str,
    body: RoleUpdateIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise NotFound("User not found")
    if target.id == user.id:
        raise Forbidden("You cannot change your own role")
    if target.role == "admin" and body.role != "admin":
        active_admins = db.scalar(
            select(func.count()).select_from(User).where(
                User.role == "admin", User.status == "active"
            )
        )
        if int(active_admins or 0) <= 1:
            raise Forbidden("At least one active administrator must remain")
    previous = target.role
    target.role = body.role
    revoked = revoke_user_sessions(db, target.id)
    append_audit(
        db,
        action="admin.role_changed",
        entity_type="user",
        entity_id=target.id,
        details={"from": previous, "to": body.role, "sessions_revoked": revoked},
        actor=user,
    )
    db.commit()
    return target


@router.patch("/users/{user_id}/status", response_model=UserOut)
def update_status(
    user_id: str,
    body: UserStatusIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise NotFound("User not found")
    if target.id == user.id:
        raise Forbidden("You cannot change your own account status")
    if target.status == body.status:
        return target
    if target.role == "admin" and body.status != "active":
        active_admins = db.scalar(
            select(func.count()).select_from(User).where(
                User.role == "admin", User.status == "active"
            )
        )
        if int(active_admins or 0) <= 1:
            raise Forbidden("At least one active administrator must remain")

    previous = target.status
    target.status = body.status
    revoked = revoke_user_sessions(db, target.id) if body.status != "active" else 0
    append_audit(
        db,
        action="admin.user_status_changed",
        entity_type="user",
        entity_id=target.id,
        details={"from": previous, "to": body.status, "sessions_revoked": revoked},
        actor=user,
    )
    db.commit()
    return target


@router.post("/users/{user_id}/unlock", response_model=MessageOut)
def unlock_user(
    user_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> MessageOut:
    target = db.get(User, user_id)
    if target is None:
        raise NotFound("User not found")
    throttle = db.scalar(select(LoginThrottle).where(LoginThrottle.email == target.email))
    if throttle is not None:
        db.delete(throttle)
    append_audit(
        db,
        action="admin.login_unlocked",
        entity_type="user",
        entity_id=target.id,
        details={"email": target.email, "was_locked": throttle is not None},
        actor=user,
    )
    db.commit()
    return MessageOut(message="Login lockout cleared")


@router.get("/users/{user_id}/sessions", response_model=list[SessionOut])
def list_user_sessions(
    user_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> list[SessionOut]:
    target = db.get(User, user_id)
    if target is None:
        raise NotFound("User not found")
    return [
        SessionOut(
            id=token.id,
            device=token.device,
            created_at=token.created_at,
            expires_at=token.expires_at,
        )
        for token in active_sessions(db, target.id)
    ]


@router.post("/users/{user_id}/sessions/revoke", response_model=MessageOut)
def revoke_user_sessions_admin(
    user_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> MessageOut:
    target = db.get(User, user_id)
    if target is None:
        raise NotFound("User not found")
    if target.id == user.id:
        raise Forbidden("Use the security page to revoke your own sessions")
    revoked = revoke_user_sessions(db, target.id)
    append_audit(
        db,
        action="admin.sessions_revoked",
        entity_type="user",
        entity_id=target.id,
        details={"sessions_revoked": revoked},
        actor=user,
    )
    db.commit()
    return MessageOut(message=f"Revoked {revoked} session(s)")


@router.post("/keys/rotate", response_model=MessageOut)
def rotate_keys(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> MessageOut:
    append_audit(
        db,
        action="admin.key_rotation_requested",
        entity_type="system",
        entity_id="master-keys",
        details={"note": "Demo stub: wire to a real KMS in production"},
        actor=user,
    )
    db.commit()
    return MessageOut(message="Key rotation request recorded (demo stub)")
