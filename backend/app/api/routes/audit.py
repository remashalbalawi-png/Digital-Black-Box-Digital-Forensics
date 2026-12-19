from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.models.audit import AuditLog
from app.models.rbac import User
from app.schemas.audit import AuditLogOut

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("")
def list_audit_logs(
    page: int = Query(default=1, ge=1), limit: int = Query(default=25, ge=1, le=100),
    action: str | None = Query(default=None, max_length=150),
    db: Session = Depends(get_db), _: User = Depends(require_permission("audit.view")),
):
    count_stmt = select(func.count(AuditLog.id))
    stmt = select(AuditLog, User.username).outerjoin(User, User.id == AuditLog.user_id).order_by(AuditLog.created_at.desc())
    if action:
        count_stmt = count_stmt.where(AuditLog.action == action)
        stmt = stmt.where(AuditLog.action == action)
    total = db.scalar(count_stmt) or 0
    rows = db.execute(stmt.offset((page - 1) * limit).limit(limit)).all()
    items = [AuditLogOut(id=a.id, audit_uuid=a.audit_uuid, user_id=a.user_id, username=username, action=a.action, resource_type=a.resource_type, resource_id=a.resource_id, ip_address=a.ip_address, details=a.details, created_at=a.created_at) for a, username in rows]
    return {"items": items, "page": page, "limit": limit, "total": total}
