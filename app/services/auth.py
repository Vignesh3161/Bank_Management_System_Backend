"""Authentication: registration, login and rotating refresh-token families."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.config import (
    EXPOSE_RESET_TOKEN,
    LOGIN_LOCK_MINUTES,
    LOGIN_MAX_ATTEMPTS,
    LOGIN_WINDOW_MINUTES,
    MFA_ISSUER,
    PASSWORD_RESET_MINUTES,
)
from app.errors import Conflict, TooManyRequests, Unauthorized, ValidationError
from app.models import LoginThrottle, PasswordResetToken, RefreshToken, User, new_id
from app.security import (
    create_access_token,
    hash_password,
    hash_refresh_token,
    new_refresh_token,
    refresh_expiry,
    verify_password,
)
from app.services.mfa import build_otpauth_uri, generate_totp_secret, verify_totp
from app.services.outbox import enqueue_event


def register_user(
    db: Session,
    *,
    email: str,
    password: str,
    full_name: str,
    role: str = "customer",
    branch_id: str | None = None,
) -> User:
    email = email.lower().strip()
    if db.scalar(select(User).where(User.email == email)) is not None:
        raise Conflict("An account with this email already exists")
    user = User(
        email=email,
        full_name=full_name.strip(),
        password_hash=hash_password(password),
        role=role,
        branch_id=branch_id,
    )
    db.add(user)
    db.flush()
    append_audit(
        db,
        action="auth.register",
        entity_type="user",
        entity_id=user.id,
        details={"email": email, "role": role},
        actor=user,
    )
    return user


def _lock_message(until: datetime) -> str:
    minutes = max(1, math.ceil((_as_utc(until) - datetime.now(UTC)).total_seconds() / 60))
    return f"Too many failed sign-in attempts. Try again in {minutes} minute(s)."


def authenticate(db: Session, *, email: str, password: str) -> User:
    email = email.lower().strip()
    now = datetime.now(UTC)
    throttle = db.scalar(select(LoginThrottle).where(LoginThrottle.email == email))
    if throttle is not None and throttle.locked_until is not None:
        if _as_utc(throttle.locked_until) > now:
            raise TooManyRequests(
                _lock_message(throttle.locked_until),
                retry_after=int((_as_utc(throttle.locked_until) - now).total_seconds()),
            )

    user = db.scalar(select(User).where(User.email == email))
    if user is None or not verify_password(user.password_hash, password):
        if throttle is None:
            throttle = LoginThrottle(email=email, failed_attempts=0)
            db.add(throttle)
        window_started = throttle.window_started_at
        if (
            window_started is None
            or _as_utc(window_started) < now - timedelta(minutes=LOGIN_WINDOW_MINUTES)
        ):
            throttle.failed_attempts = 0
            throttle.window_started_at = now
        throttle.failed_attempts += 1
        throttle.updated_at = now

        locked = throttle.failed_attempts >= LOGIN_MAX_ATTEMPTS
        if locked:
            throttle.locked_until = now + timedelta(minutes=LOGIN_LOCK_MINUTES)

        append_audit(
            db,
            action="auth.login_locked" if locked else "auth.login_failed",
            entity_type="user",
            entity_id=user.id if user else None,
            details={
                "email": email,
                "attempt": throttle.failed_attempts,
                "locked_until": throttle.locked_until.isoformat() if locked else None,
            },
            actor_role="anonymous",
        )
        db.commit()
        if locked:
            raise TooManyRequests(
                _lock_message(throttle.locked_until),
                retry_after=LOGIN_LOCK_MINUTES * 60,
            )
        raise Unauthorized("Invalid email or password")

    if user.status != "active":
        raise Unauthorized("This account is not active")

    # Successful sign-in clears the failure window for this identity.
    if throttle is not None:
        db.delete(throttle)
    return user


def _access_for(user: User, session_id: str) -> str:
    return create_access_token(
        user_id=user.id,
        role=user.role,
        branch_id=user.branch_id,
        session_id=session_id,
    )


def issue_session(db: Session, user: User, device: str | None = None) -> tuple[str, str]:
    """Return (access_token, raw_refresh_token) and persist the refresh hash."""
    raw_refresh = new_refresh_token()
    family_id = new_id()
    db.add(
        RefreshToken(
            user_id=user.id,
            family_id=family_id,
            token_hash=hash_refresh_token(raw_refresh),
            expires_at=refresh_expiry(),
            device=device,
        )
    )
    db.flush()
    return _access_for(user, family_id), raw_refresh


def rotate_refresh(db: Session, raw_token: str) -> tuple[User, str, str]:
    token_hash = hash_refresh_token(raw_token)
    token = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if token is None:
        raise Unauthorized("Invalid refresh token")

    now = datetime.now(UTC)
    if _as_utc(token.expires_at) <= now:
        raise Unauthorized("Refresh token expired")

    if token.revoked_at is not None:
        # Reuse detection: a rotated token was replayed. Revoke the whole family.
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == token.family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        append_audit(
            db,
            action="auth.refresh_reuse_detected",
            entity_type="refresh_token_family",
            entity_id=token.family_id,
            details={"user_id": token.user_id},
            actor_role="system",
        )
        db.commit()
        raise Unauthorized("Refresh token reuse detected; session revoked")

    user = db.get(User, token.user_id)
    if user is None or user.status != "active":
        raise Unauthorized("User is not active")

    token.revoked_at = now
    raw_refresh = new_refresh_token()
    replacement = RefreshToken(
        user_id=user.id,
        family_id=token.family_id,
        token_hash=hash_refresh_token(raw_refresh),
        expires_at=refresh_expiry(),
        device=token.device,
    )
    db.add(replacement)
    db.flush()
    token.replaced_by = replacement.id
    return user, _access_for(user, token.family_id), raw_refresh


def active_sessions(db: Session, user_id: str) -> list[RefreshToken]:
    now = datetime.now(UTC)
    return list(
        db.scalars(
            select(RefreshToken)
            .where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > now,
            )
            .order_by(RefreshToken.created_at.desc())
        ).all()
    )


def revoke_user_sessions(db: Session, user_id: str) -> int:
    """Revoke every unexpired refresh family for a user and return the count."""
    now = datetime.now(UTC)
    result = db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == user_id,
            RefreshToken.revoked_at.is_(None),
            RefreshToken.expires_at > now,
        )
        .values(revoked_at=now)
    )
    return int(result.rowcount or 0)


def change_password(
    db: Session,
    *,
    user: User,
    current_password: str,
    new_password: str,
) -> int:
    if not verify_password(user.password_hash, current_password):
        # 422 (not 401) so the client does not treat a mistyped current password
        # as an expired access token and refresh the session.
        raise ValidationError("Current password is incorrect")
    if verify_password(user.password_hash, new_password):
        raise ValidationError("Choose a password different from the current one")
    user.password_hash = hash_password(new_password)
    revoked = revoke_user_sessions(db, user.id)
    append_audit(
        db,
        action="auth.password_changed",
        entity_type="user",
        entity_id=user.id,
        details={"sessions_revoked": revoked},
        actor=user,
    )
    db.commit()
    return revoked


def revoke_refresh(db: Session, raw_token: str) -> None:
    token_hash = hash_refresh_token(raw_token)
    token = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if token is None:
        return
    now = datetime.now(UTC)
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == token.family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def create_password_reset(
    db: Session,
    *,
    email: str,
    requested_by: User | None = None,
) -> tuple[str | None, int]:
    """Create a single-use reset token. Always returns generic response shape.

    For privacy, callers should not reveal whether the email exists.
    """
    email = email.lower().strip()
    user = db.scalar(select(User).where(User.email == email))
    expires = datetime.now(UTC) + timedelta(minutes=PASSWORD_RESET_MINUTES)
    raw_token: str | None = None
    if user is not None and user.status == "active":
        raw_token = new_refresh_token()
        db.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_refresh_token(raw_token),
                expires_at=expires,
            )
        )
        append_audit(
            db,
            action="auth.password_reset_requested",
            entity_type="user",
            entity_id=user.id,
            details={"email": email, "requested_by_admin": bool(requested_by and requested_by.id != user.id)},
            actor=requested_by or user,
        )
        enqueue_event(
            db,
            topic="auth.password_reset_requested",
            aggregate_type="user",
            aggregate_id=user.id,
            payload={"user_id": user.id, "email": email, "expires_at": expires.isoformat()},
        )
        db.flush()
    else:
        append_audit(
            db,
            action="auth.password_reset_requested_unknown",
            entity_type="user",
            entity_id=None,
            details={"email": email},
            actor=requested_by,
            actor_role=(requested_by.role if requested_by else "anonymous"),
        )
    db.commit()
    return (raw_token if EXPOSE_RESET_TOKEN else None), PASSWORD_RESET_MINUTES


def confirm_password_reset(db: Session, *, token: str, new_password: str) -> int:
    token_hash = hash_refresh_token(token)
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash))
    now = datetime.now(UTC)
    if row is None or row.used_at is not None or _as_utc(row.expires_at) <= now:
        raise Unauthorized("Reset token is invalid or expired")
    user = db.get(User, row.user_id)
    if user is None or user.status != "active":
        raise Unauthorized("Reset token is invalid or expired")
    user.password_hash = hash_password(new_password)
    row.used_at = now
    # Invalidate outstanding reset tokens for this user.
    db.execute(
        update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
        .values(used_at=now)
    )
    revoked = revoke_user_sessions(db, user.id)
    append_audit(
        db,
        action="auth.password_reset_completed",
        entity_type="user",
        entity_id=user.id,
        details={"sessions_revoked": revoked},
        actor=user,
    )
    db.commit()
    return revoked


def begin_mfa_enrollment(db: Session, *, user: User) -> dict[str, str]:
    if user.mfa_enrolled:
        raise Conflict("MFA is already enabled")
    secret = generate_totp_secret()
    user.mfa_secret = secret
    user.mfa_enrolled = False
    append_audit(db, action="auth.mfa_enroll_started", entity_type="user", entity_id=user.id, details={}, actor=user)
    db.commit()
    return {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(secret=secret, email=user.email, issuer=MFA_ISSUER),
        "issuer": MFA_ISSUER,
    }


def confirm_mfa_enrollment(db: Session, *, user: User, code: str) -> None:
    if not user.mfa_secret:
        raise ValidationError("Start MFA enrollment first")
    if not verify_totp(user.mfa_secret, code):
        raise ValidationError("Invalid MFA code")
    user.mfa_enrolled = True
    append_audit(db, action="auth.mfa_enabled", entity_type="user", entity_id=user.id, details={}, actor=user)
    db.commit()


def disable_mfa(db: Session, *, user: User, password: str, code: str) -> None:
    if not user.mfa_enrolled or not user.mfa_secret:
        raise Conflict("MFA is not enabled")
    if not verify_password(user.password_hash, password):
        raise ValidationError("Password is incorrect")
    if not verify_totp(user.mfa_secret, code):
        raise ValidationError("Invalid MFA code")
    user.mfa_enrolled = False
    user.mfa_secret = None
    append_audit(db, action="auth.mfa_disabled", entity_type="user", entity_id=user.id, details={}, actor=user)
    db.commit()


def verify_mfa_for_login(db: Session, *, user: User, code: str | None) -> None:
    """Enforce MFA when enrolled. Demo environments may pass no code only when not enrolled."""
    if not user.mfa_enrolled:
        return
    if not user.mfa_secret or not code or not verify_totp(user.mfa_secret, code):
        raise Unauthorized("Invalid MFA code")
