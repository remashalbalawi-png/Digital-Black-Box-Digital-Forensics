from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user, require_permission
from app.core.api_errors import api_error
from app.db.session import get_db
from app.models.rbac import Permission, Role, User
from app.schemas.roles import PermissionItem, RoleOut, RolePermissionsUpdate
from app.services.audit import add_audit_log

router = APIRouter(prefix="/roles", tags=["Roles & Permissions"])


def serialize_role(role: Role) -> RoleOut:
    return RoleOut(
        id=role.id,
        code=role.code,
        name=role.name,
        description=role.description,
        is_system_role=role.is_system_role,
        permissions=[
            PermissionItem(id=p.id, code=p.code, name=p.name, description=p.description)
            for p in sorted(role.permissions, key=lambda item: item.code)
        ],
    )


@router.get("", response_model=list[RoleOut])
def list_roles(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    roles = db.scalars(
        select(Role).options(selectinload(Role.permissions)).order_by(Role.id)
    ).all()
    return [serialize_role(role) for role in roles]


@router.get("/permissions", response_model=list[PermissionItem])
def list_permissions(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    permissions = db.scalars(select(Permission).order_by(Permission.code)).all()
    return [
        PermissionItem(id=p.id, code=p.code, name=p.name, description=p.description)
        for p in permissions
    ]


@router.patch("/{role_id}/permissions", response_model=RoleOut)
def update_role_permissions(
    role_id: int,
    payload: RolePermissionsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("roles.manage")),
):
    role = db.scalar(
        select(Role).options(selectinload(Role.permissions)).where(Role.id == role_id)
    )
    if not role:
        raise api_error(404, "ROLE_NOT_FOUND", "Role not found")
    if role.code == "ADMIN":
        raise api_error(
            409,
            "ADMIN_ROLE_PROTECTED",
            "Administrator system role permissions cannot be changed",
        )

    unique_ids = sorted(set(payload.permission_ids))
    permissions = []
    if unique_ids:
        permissions = db.scalars(select(Permission).where(Permission.id.in_(unique_ids))).all()
        if len(permissions) != len(unique_ids):
            raise api_error(400, "PERMISSION_NOT_FOUND", "One or more permissions do not exist")

    before = sorted(permission.code for permission in role.permissions)
    role.permissions = list(permissions)
    after = sorted(permission.code for permission in role.permissions)

    add_audit_log(
        db,
        action="ROLE_PERMISSIONS_UPDATED",
        user_id=actor.id,
        resource_type="role",
        resource_id=str(role.id),
        request=request,
        details={"role": role.code, "before": before, "after": after},
    )
    db.commit()
    db.refresh(role)
    return serialize_role(role)
