"""FastAPI dependencies: DB session, current user and role guards."""

from __future__ import annotations

from datetime import UTC, datetime

import jwt
from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import apply_rls_context, get_db
from app.errors import Forbidden, Unauthorized
from app.models import RefreshToken, User
from app.security import decode_access_token

bearer = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise Unauthorized()
    try:
        claims = decode_access_token(credentials.credentials)
    except jwt.PyJWTError as error:
        raise Unauthorized("Invalid or expired access token") from error
    if claims.get("type") != "access":
        raise Unauthorized("Wrong token type")

    # Set DB identity from signed claims *before* reading users, so PostgreSQL
    # RLS policies (users_select) can evaluate. Values are verified below.
    claims_user_id = claims.get("sub")
    apply_rls_context(
        db,
        user_id=claims_user_id,
        role=claims.get("role"),
        branch_id=claims.get("branch"),
    )

    user = db.get(User, claims_user_id)
    if user is None or user.status != "active":
        raise Unauthorized("User is not active")

    # Access tokens are bound to a refresh-token family. Revoking the family
    # (logout, password change, role/status change, admin action) therefore
    # invalidates outstanding access tokens immediately, not just at expiry.
    session_id = claims.get("sid")
    if not session_id:
        raise Unauthorized("Session is no longer valid")
    active_session = db.scalar(
        select(RefreshToken.id).where(
            RefreshToken.family_id == session_id,
            RefreshToken.user_id == user.id,
            RefreshToken.revoked_at.is_(None),
            RefreshToken.expires_at > datetime.now(UTC),
        )
    )
    if active_session is None:
        raise Unauthorized("Session has been revoked")

    # Refresh context from the canonical user row in case claims were stale
    # (role/branch changes revoke sessions, but this keeps RLS consistent).
    apply_rls_context(db, user_id=user.id, role=user.role, branch_id=user.branch_id)
    return user


def require_roles(*roles: str):
    def guard(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise Forbidden()
        return user

    return guard


def staff_only(user: User = Depends(get_current_user)) -> User:
    if user.role == "customer":
        raise Forbidden("Staff access only")
    return user


CurrentUser = Depends(get_current_user)
