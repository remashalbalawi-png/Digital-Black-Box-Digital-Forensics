from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_current_user
from app.core.api_errors import api_error
from app.core.config import settings
from app.core.security import create_access_token, hash_password, password_needs_rehash, verify_password
from app.db.session import get_db
from app.models.rbac import Role, User
from app.schemas.auth import ChangePasswordRequest, CurrentUserOut, LoginRequest, RoleBrief, TokenResponse
from app.schemas.common import MessageResponse
from app.services.audit import add_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])


def serialize_current_user(user: User) -> CurrentUserOut:
    return CurrentUserOut(
        id=user.id,
        user_uuid=user.user_uuid,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        is_active=user.is_active,
        role=RoleBrief(id=user.role.id, code=user.role.code, name=user.role.name),
        permissions=sorted(p.code for p in user.role.permissions),
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    stmt = (
        select(User)
        .options(joinedload(User.role).selectinload(Role.permissions))
        .where(User.username == payload.username)
    )
    user = db.scalar(stmt)

    if not user:
        add_audit_log(
            db,
            action="LOGIN_FAILED",
            request=request,
            details={"username": payload.username, "reason": "unknown_user"},
        )
        db.commit()
        raise api_error(status.HTTP_401_UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid username or password")

    if not user.is_active:
        add_audit_log(
            db,
            action="LOGIN_BLOCKED",
            user_id=user.id,
            request=request,
            details={"reason": "inactive_user"},
        )
        db.commit()
        raise api_error(status.HTTP_403_FORBIDDEN, "ACCOUNT_DISABLED", "Account is disabled")

    if user.locked_until and user.locked_until > now:
        add_audit_log(
            db,
            action="LOGIN_BLOCKED",
            user_id=user.id,
            request=request,
            details={"reason": "account_locked", "locked_until": user.locked_until.isoformat()},
        )
        db.commit()
        raise api_error(status.HTTP_423_LOCKED, "ACCOUNT_LOCKED", "Account is temporarily locked")

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=settings.account_lock_minutes)
            user.failed_login_attempts = 0
        add_audit_log(
            db,
            action="LOGIN_FAILED",
            user_id=user.id,
            request=request,
            details={"reason": "wrong_password"},
        )
        db.commit()
        raise api_error(status.HTTP_401_UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid username or password")

    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    password_version = user.password_changed_at.isoformat() if user.password_changed_at else None
    token, expires_in = create_access_token(
        str(user.id),
        {"role": user.role.code, "pwdv": password_version},
    )
    add_audit_log(db, action="LOGIN_SUCCESS", user_id=user.id, request=request)
    db.commit()

    return TokenResponse(
        access_token=token,
        expires_in=expires_in,
        user=serialize_current_user(user),
    )


@router.get("/me", response_model=CurrentUserOut)
def me(user: User = Depends(get_current_user)):
    return serialize_current_user(user)


@router.post("/change-password", response_model=MessageResponse)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if not verify_password(payload.current_password, user.password_hash):
        raise api_error(
            400,
            "CURRENT_PASSWORD_INVALID",
            "Current password is incorrect",
            field="current_password",
        )
    if verify_password(payload.new_password, user.password_hash):
        raise api_error(
            400,
            "PASSWORD_REUSE",
            "New password must be different from the current password",
            field="new_password",
        )

    user.password_hash = hash_password(payload.new_password)
    user.password_changed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    user.failed_login_attempts = 0
    user.locked_until = None
    add_audit_log(
        db,
        action="PASSWORD_CHANGED",
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        request=request,
    )
    db.commit()
    return MessageResponse(message="Password changed successfully")


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    add_audit_log(db, action="LOGOUT", user_id=user.id, request=request)
    db.commit()
    return MessageResponse(message="Logged out")
