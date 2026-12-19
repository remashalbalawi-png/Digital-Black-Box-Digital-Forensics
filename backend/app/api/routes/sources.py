import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.api_errors import api_error
from app.db.session import get_db
from app.domain.telemetry_types import MANUAL_CONNECTOR_TYPES, DEVICE_SOURCE_TYPES
from app.models.rbac import User
from app.models.telemetry import Collector, CollectorSource, IntegrityStream, LogSource
from app.schemas.telemetry import LogSourceCreate, LogSourceOut, LogSourceUpdate, SourceLinkRequest
from app.services.audit import add_audit_log

router = APIRouter(prefix="/sources", tags=["Log Sources"])


def _name_exists(db: Session, name: str, exclude_id: int | None = None) -> bool:
    stmt = select(LogSource.id).where(func.lower(LogSource.name) == name.casefold())
    if exclude_id is not None:
        stmt = stmt.where(LogSource.id != exclude_id)
    return bool(db.scalar(stmt.limit(1)))


def serialize_source(db: Session, source: LogSource) -> LogSourceOut:
    link = db.scalar(
        select(CollectorSource).where(
            CollectorSource.source_id == source.id,
            CollectorSource.enabled.is_(True),
            CollectorSource.is_primary.is_(True),
        ).limit(1)
    )
    if not link:
        link = db.scalar(
            select(CollectorSource).where(
                CollectorSource.source_id == source.id,
                CollectorSource.enabled.is_(True),
            ).limit(1)
        )
    stream = db.scalar(
        select(IntegrityStream)
        .where(IntegrityStream.source_id == source.id)
        .order_by(IntegrityStream.id)
        .limit(1)
    )
    return LogSourceOut(
        id=source.id,
        source_uuid=source.source_uuid,
        name=source.name,
        source_type=source.source_type,
        hostname=source.hostname,
        ip_address=source.ip_address,
        operating_system=source.operating_system,
        environment=source.environment,
        description=source.description,
        is_active=source.is_active,
        last_event_at=source.last_event_at,
        collector_id=link.collector_id if link else None,
        collector_name=link.collector.name if link else None,
        stream_id=stream.id if stream else None,
        stream_uuid=stream.stream_uuid if stream else None,
        created_at=source.created_at,
    )


@router.get("", response_model=list[LogSourceOut])
def list_sources(
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("collectors.view")),
):
    items = db.scalars(select(LogSource).order_by(LogSource.created_at.desc())).all()
    return [serialize_source(db, item) for item in items]


@router.post("", response_model=LogSourceOut, status_code=201)
def create_source(
    payload: LogSourceCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("sources.manage")),
):
    """Create an external source linked to a manual SYSLOG/API/CUSTOM connector."""
    collector = db.get(Collector, payload.collector_id)
    if not collector:
        raise api_error(404, "COLLECTOR_NOT_FOUND", "Log connector not found", field="collector_id")
    if collector.status == "DISABLED":
        raise api_error(409, "COLLECTOR_DISABLED", "Cannot attach a source to a disabled connector", field="collector_id")
    if collector.collector_type not in MANUAL_CONNECTOR_TYPES:
        raise api_error(
            409,
            "CONNECTOR_TYPE_INVALID",
            "External sources can only be linked to SYSLOG, API, or CUSTOM connectors",
            field="collector_id",
        )
    if _name_exists(db, payload.name):
        raise api_error(409, "SOURCE_EXISTS", "A log source with this name already exists", field="name")

    source_uuid = str(uuid.uuid4())
    source = LogSource(
        source_uuid=source_uuid,
        name=payload.name.strip(),
        source_type=payload.source_type,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        operating_system=None,
        environment=payload.environment,
        description=payload.description,
        is_active=True,
        metadata_json={
            key: value for key, value in dict(payload.metadata or {}).items()
            if key != "managed_device" and not key.startswith("_")
        } or None,
    )
    try:
        db.add(source)
        db.flush()
        link = CollectorSource(
            collector_id=collector.id,
            source_id=source.id,
            is_primary=True,
            enabled=True,
        )
        stream = IntegrityStream(
            stream_uuid=str(uuid.uuid4()),
            source_id=source.id,
            name=f"{source.name} Evidence Stream"[:150],
            stream_key=f"source:{source_uuid}",
            hash_algorithm="SHA-256",
            current_sequence=0,
            status="ACTIVE",
        )
        db.add_all([link, stream])
        add_audit_log(
            db,
            action="SOURCE_CREATED",
            user_id=actor.id,
            resource_type="log_source",
            resource_id=str(source.id),
            request=request,
            details={"name": source.name, "type": source.source_type, "collector_id": collector.id},
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise api_error(409, "SOURCE_EXISTS", "A log source with this name already exists", field="name")
    except Exception:
        db.rollback()
        raise
    db.refresh(source)
    return serialize_source(db, source)


@router.patch("/{source_id}", response_model=LogSourceOut)
def update_source(
    source_id: int,
    payload: LogSourceUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("sources.manage")),
):
    source = db.get(LogSource, source_id)
    if not source:
        raise api_error(404, "SOURCE_NOT_FOUND", "Log source not found")
    changes = payload.model_dump(exclude_unset=True)
    if "metadata" in changes:
        changes["metadata_json"] = changes.pop("metadata")
    if changes.get("name") and _name_exists(db, changes["name"], exclude_id=source.id):
        raise api_error(409, "SOURCE_EXISTS", "A log source with this name already exists", field="name")
    for key, value in changes.items():
        setattr(source, key, value)
    try:
        add_audit_log(
            db,
            action="SOURCE_UPDATED",
            user_id=actor.id,
            resource_type="log_source",
            resource_id=str(source.id),
            request=request,
            details={"fields": sorted(changes.keys())},
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise api_error(409, "SOURCE_EXISTS", "A log source with this name already exists", field="name")
    db.refresh(source)
    return serialize_source(db, source)


@router.post("/{source_id}/collector", response_model=LogSourceOut)
def relink_source(
    source_id: int,
    payload: SourceLinkRequest,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("sources.manage")),
):
    source = db.get(LogSource, source_id)
    collector = db.get(Collector, payload.collector_id)
    if not source:
        raise api_error(404, "SOURCE_NOT_FOUND", "Log source not found")
    if not collector:
        raise api_error(404, "COLLECTOR_NOT_FOUND", "Log connector not found")
    if source.source_type in DEVICE_SOURCE_TYPES or bool((source.metadata_json or {}).get("managed_device")):
        raise api_error(409, "DEVICE_SOURCE_MANAGED", "Windows/Linux device sources are managed automatically and cannot be relinked manually")
    if collector.collector_type not in MANUAL_CONNECTOR_TYPES:
        raise api_error(409, "CONNECTOR_TYPE_INVALID", "External sources require a SYSLOG, API, or CUSTOM connector", field="collector_id")
    if collector.status == "DISABLED":
        raise api_error(409, "COLLECTOR_DISABLED", "Cannot link a source to a disabled connector", field="collector_id")

    current_links = db.scalars(select(CollectorSource).where(CollectorSource.source_id == source.id)).all()
    if payload.is_primary:
        for item in current_links:
            item.is_primary = False
    link = next((x for x in current_links if x.collector_id == collector.id), None)
    if link:
        link.enabled = payload.enabled
        link.is_primary = payload.is_primary
    else:
        db.add(CollectorSource(
            collector_id=collector.id,
            source_id=source.id,
            is_primary=payload.is_primary,
            enabled=payload.enabled,
        ))
    add_audit_log(
        db,
        action="SOURCE_COLLECTOR_UPDATED",
        user_id=actor.id,
        resource_type="log_source",
        resource_id=str(source.id),
        request=request,
        details={"collector_id": collector.id, "primary": payload.is_primary, "enabled": payload.enabled},
    )
    db.commit()
    db.refresh(source)
    return serialize_source(db, source)
