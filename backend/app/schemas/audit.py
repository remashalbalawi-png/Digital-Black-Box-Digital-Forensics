from datetime import datetime
from pydantic import BaseModel


class AuditLogOut(BaseModel):
    id: int
    audit_uuid: str
    user_id: int | None
    username: str | None = None
    action: str
    resource_type: str | None
    resource_id: str | None
    ip_address: str | None
    details: dict | None
    created_at: datetime
