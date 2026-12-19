import uuid

from fastapi import Header
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.api_errors import api_error
from app.db.session import SessionLocal
from app.models.telemetry import Collector
from app.services.collector_security import verify_collector_api_key


def authenticate_collector(
    x_collector_uuid: str | None = Header(default=None, alias="X-Collector-UUID"),
    x_collector_key: str | None = Header(default=None, alias="X-Collector-Key"),
) -> tuple[Session, Collector]:
    if not x_collector_uuid or not x_collector_key:
        raise api_error(401, "COLLECTOR_AUTH_REQUIRED", "Collector authentication headers are required")
    if len(x_collector_key) > 512:
        raise api_error(401, "COLLECTOR_AUTH_INVALID", "Collector authentication failed")
    try:
        collector_uuid = str(uuid.UUID(x_collector_uuid.strip()))
    except (ValueError, TypeError, AttributeError):
        raise api_error(401, "COLLECTOR_AUTH_INVALID", "Collector authentication failed")

    db = SessionLocal()
    try:
        collector = db.scalar(select(Collector).where(Collector.collector_uuid == collector_uuid))
        if not collector:
            raise api_error(401, "COLLECTOR_AUTH_INVALID", "Collector authentication failed")
        if collector.status == "DISABLED":
            raise api_error(403, "COLLECTOR_DISABLED", "Collector is disabled")
        if not verify_collector_api_key(x_collector_key, collector.authentication_identity):
            raise api_error(401, "COLLECTOR_AUTH_INVALID", "Collector authentication failed")
        return db, collector
    except Exception:
        db.close()
        raise
