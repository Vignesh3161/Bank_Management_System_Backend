"""Authentication endpoints with rotating, httpOnly refresh cookies."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.config import ACCESS_TOKEN_MINUTES, COOKIE_SECURE, REFRESH_TOKEN_DAYS
from app.db import get_db
from app.deps import get_current_user
from app.errors import Unauthorized
from app.models import User
from app.rbac import get_rbac_analysis
from app.schemas import (
    LoginIn,
    MessageOut,
    MfaConfirmIn,
    MfaDisableIn,
    MfaSetupOut,
    PasswordChangeIn,
    PasswordChangeOut,
    PasswordResetConfirmIn,
    PasswordResetRequestIn,
    PasswordResetRequestOut,
    RegisterIn,
    SessionOut,
    TokenOut,
    UserOut,
)
from app.services.auth import (
    active_sessions,
    authenticate,
    begin_mfa_enrollment,
    change_password,
    confirm_mfa_enrollment,
    confirm_password_reset,
    create_password_reset,
    disable_mfa,
    issue_session,
    register_user,
    revoke_refresh,
    revoke_user_sessions,
    rotate_refresh,
    verify_mfa_for_login,
)

router = APIRouter(prefix="/auth", tags=["auth"])
REFRESH_COOKIE = "dbi_refresh"
COOKIE_PATH = "/api/v1/auth"


def _set_refresh_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=REFRESH_COOKIE,
        value=raw_token,
        max_age=REFRESH_TOKEN_DAYS * 86_400,
        httponly=True,
        secure=COOKIE_SECURE,  # enable COOKIE_SECURE behind HTTPS in production
        samesite="lax",
        path=COOKIE_PATH,
    )


def _token_response(user: User, access_token: str) -> TokenOut:
    return TokenOut(
        access_token=access_token,
        expires_in=ACCESS_TOKEN_MINUTES * 60,
        user=UserOut.model_validate(user),
    )


@router.post("/register", response_model=TokenOut, status_code=201)
def register(payload: RegisterIn, response: Response, db: Session = Depends(get_db)) -> TokenOut:
    user = register_user(db, email=payload.email, password=payload.password, full_name=payload.full_name)
    access_token, refresh_token = issue_session(db, user, device="registration")
    db.commit()
    _set_refresh_cookie(response, refresh_token)
    return _token_response(user, access_token)


@router.post("/login", response_model=TokenOut)
def login(payload: LoginIn, response: Response, db: Session = Depends(get_db)) -> TokenOut:
    user = authenticate(db, email=payload.email, password=payload.password)
    verify_mfa_for_login(db, user=user, code=payload.mfa_code)
    access_token, refresh_token = issue_session(db, user, device="login")
    append_audit(
        db,
        action="auth.login",
        entity_type="user",
        entity_id=user.id,
        details={"role": user.role, "mfa": user.mfa_enrolled},
        actor=user,
    )
    db.commit()
    _set_refresh_cookie(response, refresh_token)
    return _token_response(user, access_token)


@router.post("/refresh", response_model=TokenOut)
def refresh(request: Request, response: Response, db: Session = Depends(get_db)) -> TokenOut:
    raw_token = request.cookies.get(REFRESH_COOKIE)
    if not raw_token:
        raise Unauthorized("Missing refresh token")
    user, access_token, new_refresh = rotate_refresh(db, raw_token)
    db.commit()
    _set_refresh_cookie(response, new_refresh)
    return _token_response(user, access_token)


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    raw_token = request.cookies.get(REFRESH_COOKIE)
    if raw_token:
        revoke_refresh(db, raw_token)
        db.commit()
    response.delete_cookie(REFRESH_COOKIE, path=COOKIE_PATH)
    return {"message": "Signed out"}


@router.post("/change-password", response_model=PasswordChangeOut)
def update_password(
    payload: PasswordChangeIn,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> PasswordChangeOut:
    revoked = change_password(
        db,
        user=user,
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
    # Password rotation invalidates every refresh family, including this one.
    response.delete_cookie(REFRESH_COOKIE, path=COOKIE_PATH)
    return PasswordChangeOut(
        message="Password updated. Sign in again with the new password.",
        sessions_revoked=revoked,
    )


@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[SessionOut]:
    return [
        SessionOut(
            id=token.id,
            device=token.device,
            created_at=token.created_at,
            expires_at=token.expires_at,
        )
        for token in active_sessions(db, user.id)
    ]


@router.post("/sessions/revoke", response_model=PasswordChangeOut)
def revoke_sessions(
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> PasswordChangeOut:
    revoked = revoke_user_sessions(db, user.id)
    append_audit(
        db,
        action="auth.sessions_revoked",
        entity_type="user",
        entity_id=user.id,
        details={"sessions_revoked": revoked, "scope": "self"},
        actor=user,
    )
    db.commit()
    response.delete_cookie(REFRESH_COOKIE, path=COOKIE_PATH)
    return PasswordChangeOut(
        message="All sessions revoked. Sign in again.",
        sessions_revoked=revoked,
    )


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(user)


@router.get("/rbac")
def rbac_analysis(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    """Return effective permissions for the current user and cross-role RBAC metrics matrix."""
    return get_rbac_analysis(user, db=db)


@router.post("/password-reset/request", response_model=PasswordResetRequestOut)
def password_reset_request(payload: PasswordResetRequestIn, db: Session = Depends(get_db)) -> PasswordResetRequestOut:
    token, minutes = create_password_reset(db, email=payload.email)
    return PasswordResetRequestOut(
        message="If the account exists, a password reset token was issued.",
        reset_token=token,
        expires_in_minutes=minutes,
    )


@router.post("/password-reset/confirm", response_model=PasswordChangeOut)
def password_reset_confirm(payload: PasswordResetConfirmIn, db: Session = Depends(get_db)) -> PasswordChangeOut:
    revoked = confirm_password_reset(db, token=payload.token, new_password=payload.new_password)
    return PasswordChangeOut(message="Password reset complete. Sign in with the new password.", sessions_revoked=revoked)


@router.post("/mfa/setup", response_model=MfaSetupOut)
def mfa_setup(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> MfaSetupOut:
    return MfaSetupOut(**begin_mfa_enrollment(db, user=user))


@router.post("/mfa/confirm", response_model=MessageOut)
def mfa_confirm(payload: MfaConfirmIn, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> MessageOut:
    confirm_mfa_enrollment(db, user=user, code=payload.code)
    return MessageOut(message="MFA enabled")


@router.post("/mfa/disable", response_model=MessageOut)
def mfa_disable(payload: MfaDisableIn, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> MessageOut:
    disable_mfa(db, user=user, password=payload.password, code=payload.code)
    return MessageOut(message="MFA disabled")
