from pydantic import BaseModel, Field


class PermissionItem(BaseModel):
    id: int
    code: str
    name: str
    description: str | None


class RoleOut(BaseModel):
    id: int
    code: str
    name: str
    description: str | None
    is_system_role: bool
    permissions: list[PermissionItem]


class RolePermissionsUpdate(BaseModel):
    permission_ids: list[int] = Field(default_factory=list)
