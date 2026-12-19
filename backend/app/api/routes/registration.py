"""Public registration: active accounts with a restricted demo operator role."""
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from threading import BoundedSemaphore, Lock

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.api.deps import SELF_REGISTERED_PERMISSIONS
from app.core.api_errors import api_error
from app.core.security import hash_password
from app.db.session import get_db
from app.models.rbac import Role, User
from app.schemas.users import UserCreate
from app.services.audit import add_audit_log
from app.api.routes.users import _username_exists, _email_exists

router = APIRouter(prefix="/auth", tags=["Authentication"])

class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=100)
    email: EmailStr = Field(max_length=255)
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=10, max_length=256)
    confirm_password: str = Field(min_length=10, max_length=256)

    @field_validator("username", mode="before")
    @classmethod
    def clean_username(cls, value):
        return UserCreate.normalize_username(value)

    @field_validator("full_name", mode="before")
    @classmethod
    def clean_name(cls, value):
        return UserCreate.clean_full_name(value)

    @field_validator("email")
    @classmethod
    def clean_email(cls, value):
        return UserCreate.normalize_email(value)

    @field_validator("password")
    @classmethod
    def password_strength(cls, value):
        return UserCreate.password_strength(value)

    @field_validator("confirm_password")
    @classmethod
    def passwords_match(cls, value, info):
        if "password" in info.data and value != info.data["password"]:
            raise ValueError("Passwords do not match")
        return value

class RegistrationResult(BaseModel):
    status: str = "active"
    message: str = "Account created and activated. You can sign in now."

# Per-worker rate limits: bounded memory, no trust in raw forwarded headers.
_lock = Lock()
_global = deque()
_ips = {}
_hash_slots = BoundedSemaphore(2)

def _limit(request: Request):
    now = time.monotonic()
    ip = request.client.host if request.client else "unknown"
    with _lock:
        while _global and now - _global[0] >= 60:
            _global.popleft()
        for key, queue in list(_ips.items()):
            while queue and now - queue[0] >= 600:
                queue.popleft()
            if not queue:
                del _ips[key]
        queue = _ips.get(ip)
        if len(_global) >= 30 or (queue is not None and len(queue) >= 5) or (queue is None and len(_ips) >= 2048):
            raise api_error(429, "REGISTRATION_RATE_LIMIT", "Too many registration attempts. Try again later.")
        _global.append(now)
        _ips.setdefault(ip, deque()).append(now)


SELF_REGISTERED_ROLE = "SELF_REGISTERED"


def _default_role(db):
    role = db.scalar(select(Role).options(selectinload(Role.permissions)).where(Role.code == SELF_REGISTERED_ROLE))
    if (role is None or role.code != SELF_REGISTERED_ROLE or not role.is_system_role
            or {p.code for p in role.permissions} != SELF_REGISTERED_PERMISSIONS):
        raise api_error(503, "REGISTRATION_UNAVAILABLE", "Registration is temporarily unavailable")
    return role

@router.post("/register", response_model=RegistrationResult, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    _limit(request)
    if _username_exists(db, payload.username):
        raise api_error(409, "USERNAME_EXISTS", "Username is already in use", field="username")
    if _email_exists(db, payload.email):
        raise api_error(409, "EMAIL_EXISTS", "Email address is already in use", field="email")
    if not _hash_slots.acquire(blocking=False):
        raise api_error(429, "REGISTRATION_RATE_LIMIT", "Too many registration attempts. Try again later.")
    try:
        encoded = hash_password(payload.password)
    finally:
        _hash_slots.release()
    try:
        role = _default_role(db)
        user = User(user_uuid=str(uuid.uuid4()), username=payload.username, email=payload.email,
                    full_name=payload.full_name, password_hash=encoded, role_id=role.id,
                    is_active=True, password_changed_at=datetime.now(timezone.utc).replace(tzinfo=None))
        db.add(user)
        db.flush()
        audit = add_audit_log(db, action="USER_SELF_REGISTERED", resource_type="user",
                              resource_id=str(user.id), request=request,
                              details={"role_id": role.id, "status": "active", "activation": "automatic"})
        if audit.user_agent:
            audit.user_agent = audit.user_agent[:1000]
        if audit.ip_address:
            audit.ip_address = audit.ip_address[:45]
        db.commit()
    except IntegrityError:
        db.rollback()
        # A concurrent signup can hit the database uniqueness constraints.
        raise api_error(409, "USER_CONFLICT", "Username or email is already in use")
    except Exception:
        db.rollback()
        raise
    return RegistrationResult()
