import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.api_errors import api_error
from app.core.config import settings
from app.db.session import get_db
from app.domain.telemetry_types import DEVICE_COLLECTOR_TYPES, MANUAL_CONNECTOR_TYPES
from app.models.rbac import User
from app.models.telemetry import Collector, CollectorSource, IntegrityStream, LogSource, SecurityEvent
from app.schemas.telemetry import (
    CollectorCreate,
    CollectorCreateResult,
    CollectorKeyResult,
    CollectorOut,
    CollectorUpdate,
    EnrollmentTokenResult,
    LogSourceOut,
    ManagedDeviceCreate,
    ManagedDeviceCreateResult,
)
from app.services.audit import add_audit_log
from app.services.collector_security import (
    enrollment_expiry,
    generate_collector_api_key,
    generate_enrollment_token,
    hash_collector_api_key,
    hash_enrollment_token,
)

router = APIRouter(prefix="/collectors", tags=["Collectors"])


def _name_exists(db: Session, model, name: str) -> bool:
    return bool(db.scalar(select(model.id).where(func.lower(model.name) == name.casefold()).limit(1)))


def effective_status(collector: Collector, offline_seconds: int | None = None) -> str:
    offline_seconds = offline_seconds or settings.collector_offline_seconds
    if collector.status == "DISABLED":
        return "DISABLED"
    if collector.last_seen_at is None:
        return "UNKNOWN"
    if collector.status == "DEGRADED":
        return "DEGRADED"
    if datetime.utcnow() - collector.last_seen_at > timedelta(seconds=offline_seconds):
        return "OFFLINE"
    return "ONLINE"


def serialize_collector(db: Session, collector: Collector) -> CollectorOut:
    source_count = db.scalar(
        select(func.count(CollectorSource.id)).where(
            CollectorSource.collector_id == collector.id,
            CollectorSource.enabled.is_(True),
        )
    ) or 0
    primary_link = db.scalar(
        select(CollectorSource).where(
            CollectorSource.collector_id == collector.id,
            CollectorSource.enabled.is_(True),
            CollectorSource.is_primary.is_(True),
        ).order_by(CollectorSource.id).limit(1)
    )
    source = primary_link.source if primary_link else None
    stream = None
    if source is not None:
        stream = db.scalar(
            select(IntegrityStream)
            .where(IntegrityStream.source_id == source.id)
            .order_by(IntegrityStream.id)
            .limit(1)
        )
    event_count = db.scalar(
        select(func.count(SecurityEvent.id)).where(SecurityEvent.collector_id == collector.id)
    ) or 0
    return CollectorOut(
        id=collector.id,
        collector_uuid=collector.collector_uuid,
        name=collector.name,
        collector_type=collector.collector_type,
        hostname=collector.hostname,
        ip_address=collector.ip_address,
        version=collector.version,
        description=collector.description,
        status=collector.status,
        effective_status=effective_status(collector),
        last_seen_at=collector.last_seen_at,
        source_count=source_count,
        primary_source_uuid=source.source_uuid if source else None,
        primary_source_name=source.name if source else None,
        operating_system=source.operating_system if source else None,
        environment=source.environment if source else None,
        last_event_at=source.last_event_at if source else None,
        event_count=event_count,
        integrity_status=stream.status if stream else None,
        created_at=collector.created_at,
    )


@router.get("", response_model=list[CollectorOut])
def list_collectors(
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("collectors.view")),
):
    items = db.scalars(select(Collector).order_by(Collector.created_at.desc())).all()
    return [serialize_collector(db, item) for item in items]


@router.post("/devices", response_model=ManagedDeviceCreateResult, status_code=201)
def create_managed_device(
    payload: ManagedDeviceCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("collectors.manage")),
):
    """Create the endpoint identity, source, stream and one-time enrollment atomically."""
    name = payload.name.strip()
    if _name_exists(db, Collector, name):
        raise api_error(409, "COLLECTOR_EXISTS", "A device or connector with this name already exists", field="name")
    if _name_exists(db, LogSource, name):
        raise api_error(409, "SOURCE_EXISTS", "A log source with this name already exists", field="name")

    collector = Collector(
        collector_uuid=str(uuid.uuid4()),
        name=name,
        collector_type=payload.platform,
        hostname=None,
        ip_address=None,
        version=None,
        description=payload.description,
        status="UNKNOWN",
        authentication_identity=None,
        metadata_json={"managed_device": True, "environment": payload.environment},
    )
    source_uuid = str(uuid.uuid4())
    source = LogSource(
        source_uuid=source_uuid,
        name=name,
        source_type=payload.platform,
        hostname=None,
        ip_address=None,
        operating_system=None,
        environment=payload.environment,
        description=payload.description,
        is_active=True,
        metadata_json={"managed_device": True},
    )

    try:
        db.add_all([collector, source])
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
            name=f"{name} Evidence Stream"[:150],
            stream_key=f"source:{source_uuid}",
            hash_algorithm="SHA-256",
            current_sequence=0,
            status="ACTIVE",
        )
        db.add_all([link, stream])
        db.flush()

        token = generate_enrollment_token()
        expires_at = enrollment_expiry(15)
        metadata = dict(collector.metadata_json or {})
        metadata["_enrollment"] = {
            "token_hash": hash_enrollment_token(token),
            "expires_at": expires_at.isoformat(timespec="seconds"),
            "issued_by": actor.username,
        }
        collector.metadata_json = metadata

        add_audit_log(
            db,
            action="MANAGED_DEVICE_CREATED",
            user_id=actor.id,
            resource_type="collector",
            resource_id=str(collector.id),
            request=request,
            details={"name": name, "platform": payload.platform, "source_id": source.id},
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise api_error(409, "DEVICE_EXISTS", "A device with this name already exists", field="name")
    except Exception:
        db.rollback()
        raise

    db.refresh(collector)
    db.refresh(source)
    collector_out = serialize_collector(db, collector)
    source_out = LogSourceOut(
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
        collector_id=collector.id,
        collector_name=collector.name,
        stream_id=stream.id,
        stream_uuid=stream.stream_uuid,
        created_at=source.created_at,
    )
    return ManagedDeviceCreateResult(
        collector=collector_out,
        source=source_out,
        enrollment_token=token,
        expires_at=expires_at,
    )


@router.post("", response_model=CollectorCreateResult, status_code=201)
def create_collector(
    payload: CollectorCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("collectors.manage")),
):
    """Create a manual external log connector (SYSLOG, API or CUSTOM)."""
    name = payload.name.strip()
    if payload.collector_type not in MANUAL_CONNECTOR_TYPES:
        raise api_error(422, "CONNECTOR_TYPE_INVALID", "Manual connectors must be SYSLOG, API, or CUSTOM", field="collector_type")
    if _name_exists(db, Collector, name):
        raise api_error(409, "COLLECTOR_EXISTS", "A device or connector with this name already exists", field="name")

    api_key = generate_collector_api_key()
    metadata = {
        key: value for key, value in dict(payload.metadata or {}).items()
        if key not in {"managed_device", "connector", "_enrollment"} and not key.startswith("_")
    }
    metadata["connector"] = True
    collector = Collector(
        collector_uuid=str(uuid.uuid4()),
        name=name,
        collector_type=payload.collector_type,
        hostname=None,
        ip_address=None,
        version=None,
        description=payload.description,
        status="UNKNOWN",
        authentication_identity=hash_collector_api_key(api_key),
        metadata_json=metadata,
    )
    try:
        db.add(collector)
        db.flush()
        add_audit_log(
            db,
            action="COLLECTOR_CREATED",
            user_id=actor.id,
            resource_type="collector",
            resource_id=str(collector.id),
            request=request,
            details={"name": collector.name, "type": collector.collector_type},
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise api_error(409, "COLLECTOR_EXISTS", "A connector with this name already exists", field="name")
    except Exception:
        db.rollback()
        raise
    db.refresh(collector)
    base = serialize_collector(db, collector).model_dump()
    return CollectorCreateResult(**base, api_key=api_key)


@router.patch("/{collector_id}", response_model=CollectorOut)
def update_collector(
    collector_id: int,
    payload: CollectorUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("collectors.manage")),
):
    collector = db.get(Collector, collector_id)
    if not collector:
        raise api_error(404, "COLLECTOR_NOT_FOUND", "Collector not found")
    changes = payload.model_dump(exclude_unset=True)
    if "metadata" in changes:
        changes["metadata_json"] = changes.pop("metadata")
    if changes.get("name") and _name_exists(db, Collector, changes["name"]):
        current = collector.name.casefold()
        if changes["name"].casefold() != current:
            raise api_error(409, "COLLECTOR_EXISTS", "A device or connector with this name already exists", field="name")
    for key, value in changes.items():
        setattr(collector, key, value)
    try:
        add_audit_log(
            db,
            action="COLLECTOR_UPDATED",
            user_id=actor.id,
            resource_type="collector",
            resource_id=str(collector.id),
            request=request,
            details={"fields": sorted(changes.keys())},
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise api_error(409, "COLLECTOR_EXISTS", "A device or connector with this name already exists", field="name")
    db.refresh(collector)
    return serialize_collector(db, collector)


@router.post("/{collector_id}/regenerate-key", response_model=CollectorKeyResult)
def regenerate_key(
    collector_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("collectors.manage")),
):
    collector = db.get(Collector, collector_id)
    if not collector:
        raise api_error(404, "COLLECTOR_NOT_FOUND", "Collector not found")
    api_key = generate_collector_api_key()
    collector.authentication_identity = hash_collector_api_key(api_key)
    add_audit_log(
        db,
        action="COLLECTOR_KEY_ROTATED",
        user_id=actor.id,
        resource_type="collector",
        resource_id=str(collector.id),
        request=request,
    )
    db.commit()
    return CollectorKeyResult(collector_uuid=collector.collector_uuid, api_key=api_key)


@router.post("/{collector_id}/enrollment-token", response_model=EnrollmentTokenResult)
def create_enrollment_token(
    collector_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("collectors.manage")),
):
    collector = db.get(Collector, collector_id)
    if not collector:
        raise api_error(404, "COLLECTOR_NOT_FOUND", "Collector not found")
    if collector.collector_type not in DEVICE_COLLECTOR_TYPES:
        raise api_error(409, "ENROLLMENT_NOT_SUPPORTED", "Enrollment tokens are only for Windows/Linux device agents")
    if collector.status == "DISABLED":
        raise api_error(409, "COLLECTOR_DISABLED", "Enable the device before generating an enrollment token")

    source_link = db.scalar(
        select(CollectorSource).where(
            CollectorSource.collector_id == collector.id,
            CollectorSource.enabled.is_(True),
            CollectorSource.is_primary.is_(True),
        ).order_by(CollectorSource.id)
    )
    if not source_link:
        raise api_error(409, "SOURCE_REQUIRED", "Device does not have an active primary log source")

    token = generate_enrollment_token()
    expires_at = enrollment_expiry(15)
    metadata = dict(collector.metadata_json or {})
    metadata["_enrollment"] = {
        "token_hash": hash_enrollment_token(token),
        "expires_at": expires_at.isoformat(timespec="seconds"),
        "issued_by": actor.username,
    }
    collector.metadata_json = metadata
    add_audit_log(
        db,
        action="COLLECTOR_ENROLLMENT_TOKEN_CREATED",
        user_id=actor.id,
        resource_type="collector",
        resource_id=str(collector.id),
        request=request,
        details={"expires_at": expires_at.isoformat(timespec="seconds")},
    )
    db.commit()
    return EnrollmentTokenResult(
        collector_uuid=collector.collector_uuid,
        enrollment_token=token,
        expires_at=expires_at,
    )
