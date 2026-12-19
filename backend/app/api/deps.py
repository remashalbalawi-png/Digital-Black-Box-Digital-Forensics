from typing import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import settings
from app.core.security import decode_access_token
from app.db.session import get_db
from app.models.rbac import Role, User

bearer = HTTPBearer(auto_error=False)

# Public demo operator: intentionally restricted to the selected non-admin capabilities.
SELF_REGISTERED_PERMISSIONS = frozenset({
    "dashboard.view", "events.view", "collectors.view", "detections.view",
    "collectors.manage", "sources.manage", "detections.manage",
    "cases.view", "cases.create", "cases.update", "integrity.verify",
})


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        payload = decode_access_token(credentials.credentials)
        user_id = int(payload["sub"])
    except (jwt.InvalidTokenError, KeyError, ValueError, TypeError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")

    stmt = (
        select(User)
        .options(joinedload(User.role).selectinload(Role.permissions))
        .where(User.id == user_id)
    )
    user = db.scalar(stmt)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User is inactive or does not exist")

    # Password changes invalidate all previously issued sessions for this user.
    current_pwdv = user.password_changed_at.isoformat() if user.password_changed_at else None
    if payload.get("pwdv") != current_pwdv:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired after password change")

    # Keep public registration separate from administrative permissions.
    if user.role.code == "SELF_REGISTERED":
        prefix = settings.api_prefix.rstrip("/")
        path = request.url.path
        method = request.method
        personal = {("GET", prefix + "/auth/me"),
                    ("POST", prefix + "/auth/logout"),
                    ("POST", prefix + "/auth/change-password")}
        if (method, path) not in personal:
            permissions = {p.code for p in user.role.permissions}
            if permissions != SELF_REGISTERED_PERMISSIONS:
                raise HTTPException(status_code=403, detail="Public demo operator role is not configured safely")
            relative = path[len(prefix):] if path.startswith(prefix + "/") else ""
            # Explicitly allow only existing operator-facing routes, in addition to RBAC.
            sections = ("/dashboard", "/events", "/collectors", "/sources", "/detections", "/cases", "/integrity")
            read_allowed = method == "GET" and any(relative == v or relative.startswith(v + "/") for v in sections)
            case_write = (method == "POST" and relative == "/cases") or (
                method in {"POST", "PATCH", "DELETE"} and relative.startswith("/cases/"))
            verify = method == "POST" and relative.startswith("/integrity/") and relative.endswith("/verify")
            # Restrict operational writes to the existing route families; their
            # own require_permission checks still apply to every request.
            operator_write = method in {"POST", "PATCH", "DELETE"} and any(
                relative == v or relative.startswith(v + "/")
                for v in ("/collectors", "/sources", "/detections")
            )
            if not (read_allowed or case_write or verify or operator_write):
                raise HTTPException(status_code=403, detail="This action is not available to public demo operator accounts")

    return user


def require_permission(permission_code: str) -> Callable:
    def dependency(user: User = Depends(get_current_user)) -> User:
        allowed = {p.code for p in user.role.permissions}
        if permission_code not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing permission: {permission_code}",
            )
        return user

    return dependency
