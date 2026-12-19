import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.api_errors import api_error
from app.core.security import hash_password, verify_password
from app.db.session import get_db
from app.models.rbac import Role, User
from app.schemas.common import MessageResponse
from app.schemas.users import PasswordReset, UserCreate, UserOut, UserUpdate
from app.services.audit import add_audit_log
from app.services.user_policy import user_transition_violation

router = APIRouter(prefix="/users", tags=["Users"])


def to_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        user_uuid=user.user_uuid,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role_id=user.role_id,
        role_code=user.role.code,
        role_name=user.role.name,
        is_active=user.is_active,
        failed_login_attempts=user.failed_login_attempts,
        locked_until=user.locked_until,
        last_login_at=user.last_login_at,
        password_changed_at=user.password_changed_at,
        created_at=user.created_at,
    )


def _role_by_code(db: Session, code: str) -> Role | None:
    return db.scalar(select(Role).where(Role.code == code))



def _username_exists(db: Session, username: str, *, exclude_id: int | None = None) -> bool:
    stmt = select(User.id).where(func.lower(User.username) == username.lower())
    if exclude_id is not None:
        stmt = stmt.where(User.id != exclude_id)
    return db.scalar(stmt.limit(1)) is not None


def _email_exists(db: Session, email: str, *, exclude_id: int | None = None) -> bool:
    stmt = select(User.id).where(func.lower(User.email) == email.lower())
    if exclude_id is not None:
        stmt = stmt.where(User.id != exclude_id)
    return db.scalar(stmt.limit(1)) is not None


def _raise_integrity_conflict(exc: IntegrityError):
    raw = str(getattr(exc, "orig", exc)).lower()
    if "email" in raw:
        raise api_error(409, "EMAIL_EXISTS", "Email address is already in use", field="email")
    if "username" in raw:
        raise api_error(409, "USERNAME_EXISTS", "Username is already in use", field="username")
    raise api_error(409, "USER_CONFLICT", "User data conflicts with an existing record")


@router.get("")
def list_users(
    search: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("users.manage")),
):
    filters = []
    if search:
        normalized = search.strip()
        like = f"%{normalized}%"
        filters.append(
            or_(
                User.username.like(like),
                User.full_name.like(like),
                User.email.like(like),
            )
        )

    count_stmt = select(func.count(User.id))
    stmt = select(User).order_by(User.created_at.desc())
    if filters:
        count_stmt = count_stmt.where(*filters)
        stmt = stmt.where(*filters)
    total = db.scalar(count_stmt) or 0
    rows = db.scalars(stmt.offset((page - 1) * limit).limit(limit)).all()
    return {"items": [to_out(u) for u in rows], "page": page, "limit": limit, "total": total}


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("users.manage")),
):
    if _username_exists(db, payload.username):
        raise api_error(409, "USERNAME_EXISTS", "Username is already in use", field="username")
    if payload.email and _email_exists(db, payload.email):
        raise api_error(409, "EMAIL_EXISTS", "Email address is already in use", field="email")

    role = db.get(Role, payload.role_id)
    if not role:
        raise api_error(400, "ROLE_NOT_FOUND", "Selected role does not exist", field="role_id")

    user = User(
        user_uuid=str(uuid.uuid4()),
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name,
        role_id=payload.role_id,
        is_active=payload.is_active,
        password_changed_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db.add(user)
    try:
        db.flush()
        add_audit_log(
            db,
            action="USER_CREATED",
            user_id=actor.id,
            resource_type="user",
            resource_id=str(user.id),
            request=request,
            details={"username": user.username, "role_id": user.role_id, "email": user.email},
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        _raise_integrity_conflict(exc)

    db.refresh(user)
    return to_out(user)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("users.manage")),
):
    user = db.get(User, user_id)
    if not user:
        raise api_error(404, "USER_NOT_FOUND", "User not found")

    changes = payload.model_dump(exclude_unset=True)
    admin_role = _role_by_code(db, "ADMIN")
    if admin_role is None:
        raise api_error(500, "ADMIN_ROLE_MISSING", "Administrator role is missing from the database")

    requested_role_id = changes.get("role_id", user.role_id)
    requested_active = changes.get("is_active", user.is_active)
    requested_role = db.get(Role, requested_role_id)
    if not requested_role:
        raise api_error(400, "ROLE_NOT_FOUND", "Selected role does not exist", field="role_id")

    violation = user_transition_violation(
        actor_id=actor.id,
        target_id=user.id,
        target_role_code=user.role.code,
        requested_role_code=requested_role.code,
        requested_active=bool(requested_active),
    )
    if violation == "ADMIN_ACCOUNT_PROTECTED":
        raise api_error(
            409,
            violation,
            "Administrator accounts cannot be disabled or demoted from user management",
        )
    if violation == "SELF_DISABLE_FORBIDDEN":
        raise api_error(
            409,
            violation,
            "You cannot disable your own account",
            field="is_active",
        )

    if "email" in changes and changes["email"] is not None:
        if _email_exists(db, changes["email"], exclude_id=user.id):
            raise api_error(409, "EMAIL_EXISTS", "Email address is already in use", field="email")

    before = {
        "full_name": user.full_name,
        "email": user.email,
        "role_id": user.role_id,
        "is_active": user.is_active,
    }
    for key, value in changes.items():
        setattr(user, key, value)

    add_audit_log(
        db,
        action="USER_UPDATED",
        user_id=actor.id,
        resource_type="user",
        resource_id=str(user.id),
        request=request,
        details={
            "fields": sorted(changes.keys()),
            "before": before,
            "after": {key: getattr(user, key) for key in before},
        },
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        _raise_integrity_conflict(exc)

    db.refresh(user)
    return to_out(user)


@router.post("/{user_id}/reset-password", response_model=MessageResponse)
def reset_password(
    user_id: int,
    payload: PasswordReset,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("users.manage")),
):
    user = db.get(User, user_id)
    if not user:
        raise api_error(404, "USER_NOT_FOUND", "User not found")

    if user.id == actor.id:
        raise api_error(
            409,
            "USE_CHANGE_PASSWORD",
            "Use the change-password action to update your own password",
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
        action="USER_PASSWORD_RESET",
        user_id=actor.id,
        resource_type="user",
        resource_id=str(user.id),
        request=request,
        details={"target_username": user.username},
    )
    db.commit()
    return MessageResponse(message="Password reset successfully")
