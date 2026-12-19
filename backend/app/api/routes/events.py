from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import require_permission
from app.core.api_errors import api_error
from app.db.session import get_db
from app.domain.telemetry_types import DEVICE_COLLECTOR_TYPES
from app.models.rbac import User
from app.models.telemetry import Collector, CollectorSource, EventIntegrity, LogSource, SecurityEvent
from app.schemas.telemetry import (
    EventDetail,
    EventFilterDeviceOption,
    EventFilterOptions,
    EventFilterSourceOption,
    EventListItem,
    EventListResponse,
)
from app.services.integrity import to_utc_naive
from app.services.normalization import derive_activity_target, derive_display_event_type, derive_source_event_id

router = APIRouter(prefix="/events", tags=["Security Events"])


def _metadata_value(data: dict | None, key: str) -> str | None:
    if not data:
        return None
    value = data.get(key)
    if value in (None, ""):
        return None
    return str(value)


def list_item(event: SecurityEvent) -> EventListItem:
    integrity = event.integrity
    normalized_data = event.normalized_data or {}
    return EventListItem(
        id=event.id,
        event_uuid=event.event_uuid,
        event_type=event.event_type,
        display_event_type=derive_display_event_type(
            event.source.source_type,
            event.event_type,
            event.normalized_data,
        ),
        source_event_id=derive_source_event_id(event.normalized_data),
        activity_target=derive_activity_target(
            event.source.source_type,
            event.event_type,
            normalized_data,
            process_name=event.process_name,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
        ),
        category=event.category,
        severity=event.severity,
        hostname=event.hostname,
        username=event.username,
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        original_timestamp=event.original_timestamp,
        received_timestamp=event.received_timestamp,
        source_id=event.source_id,
        source_name=event.source.name,
        source_type=event.source.source_type,
        collector_id=event.collector_id,
        collector_name=event.collector.name,
        collector_type=event.collector.collector_type,
        sensor=_metadata_value(normalized_data, "sensor"),
        evidence_strength=_metadata_value(normalized_data, "forensic_strength"),
        sequence_number=integrity.sequence_number if integrity else None,
        verification_status=integrity.verification_status if integrity else None,
    )


@router.get("", response_model=EventListResponse)
def search_events(
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=50, ge=1, le=200),
    q: str | None = Query(default=None, max_length=255),
    source_id: int | None = Query(default=None, ge=1),
    collector_id: int | None = Query(default=None, ge=1),
    source_type: str | None = Query(default=None, max_length=30),
    category: str | None = Query(default=None, max_length=100),
    severity: str | None = Query(default=None, max_length=20),
    event_type: str | None = Query(default=None, max_length=100),
    username: str | None = Query(default=None, max_length=255),
    source_ip: str | None = Query(default=None, max_length=45),
    destination_ip: str | None = Query(default=None, max_length=45),
    verification_status: str | None = Query(default=None, max_length=20),
    start: datetime | None = None,
    end: datetime | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("events.view")),
):
    filters = []
    if source_id:
        filters.append(SecurityEvent.source_id == source_id)
    if collector_id:
        filters.append(SecurityEvent.collector_id == collector_id)
    if source_type:
        filters.append(SecurityEvent.source.has(LogSource.source_type == source_type.strip().upper()))
    if category:
        filters.append(SecurityEvent.category == category.strip().upper())
    if severity:
        filters.append(SecurityEvent.severity == severity.strip().upper())
    if event_type:
        filters.append(SecurityEvent.event_type == event_type.strip().upper())
    if username:
        filters.append(SecurityEvent.username.like(f"%{username.strip()}%"))
    if source_ip:
        filters.append(SecurityEvent.source_ip == source_ip.strip())
    if destination_ip:
        filters.append(SecurityEvent.destination_ip == destination_ip.strip())
    if verification_status:
        verification_value = verification_status.strip().upper()
        if verification_value == "MISSING":
            filters.append(or_(
                ~SecurityEvent.integrity.has(),
                SecurityEvent.integrity.has(EventIntegrity.verification_status == "MISSING"),
            ))
        else:
            filters.append(SecurityEvent.integrity.has(EventIntegrity.verification_status == verification_value))
    if start:
        filters.append(SecurityEvent.received_timestamp >= to_utc_naive(start))
    if end:
        filters.append(SecurityEvent.received_timestamp <= to_utc_naive(end))
    if q and q.strip():
        needle = f"%{q.strip()}%"
        filters.append(or_(
            SecurityEvent.event_type.like(needle),
            SecurityEvent.category.like(needle),
            SecurityEvent.username.like(needle),
            SecurityEvent.hostname.like(needle),
            SecurityEvent.source_ip.like(needle),
            SecurityEvent.destination_ip.like(needle),
            SecurityEvent.raw_event.like(needle),
            SecurityEvent.source.has(LogSource.name.like(needle)),
            SecurityEvent.collector.has(Collector.name.like(needle)),
        ))

    total = db.scalar(select(func.count(SecurityEvent.id)).where(*filters)) or 0
    stmt = (
        select(SecurityEvent)
        .options(
            joinedload(SecurityEvent.source),
            joinedload(SecurityEvent.collector),
            joinedload(SecurityEvent.integrity),
        )
        .where(*filters)
        .order_by(SecurityEvent.received_timestamp.desc(), SecurityEvent.id.desc())
        .offset((page - 1) * limit)
        .limit(limit)
    )
    items = db.scalars(stmt).unique().all()
    return EventListResponse(items=[list_item(item) for item in items], total=total, page=page, limit=limit)


@router.get("/filter-options", response_model=EventFilterOptions)
def event_filter_options(
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("events.view")),
):
    device_rows = db.execute(
        select(
            Collector.id,
            Collector.name,
            Collector.collector_type,
            func.count(SecurityEvent.id).label("event_count"),
        )
        .outerjoin(SecurityEvent, SecurityEvent.collector_id == Collector.id)
        .where(Collector.collector_type.in_(DEVICE_COLLECTOR_TYPES))
        .group_by(Collector.id, Collector.name, Collector.collector_type)
        .order_by(Collector.name)
    ).all()

    source_rows = db.execute(
        select(
            LogSource.id,
            LogSource.name,
            LogSource.source_type,
            func.min(CollectorSource.collector_id).label("collector_id"),
            func.count(func.distinct(SecurityEvent.id)).label("event_count"),
        )
        .outerjoin(CollectorSource, CollectorSource.source_id == LogSource.id)
        .outerjoin(SecurityEvent, SecurityEvent.source_id == LogSource.id)
        .group_by(LogSource.id, LogSource.name, LogSource.source_type)
        .order_by(LogSource.name)
    ).all()

    categories = [
        value for value in db.scalars(
            select(SecurityEvent.category)
            .where(SecurityEvent.category.is_not(None))
            .distinct()
            .order_by(SecurityEvent.category)
        ).all()
        if value
    ]
    event_types = [
        value for value in db.scalars(
            select(SecurityEvent.event_type)
            .where(SecurityEvent.event_type.is_not(None))
            .distinct()
            .order_by(SecurityEvent.event_type)
        ).all()
        if value
    ]

    return EventFilterOptions(
        devices=[
            EventFilterDeviceOption(
                id=row.id,
                name=row.name,
                collector_type=row.collector_type,
                event_count=int(row.event_count or 0),
            )
            for row in device_rows
        ],
        sources=[
            EventFilterSourceOption(
                id=row.id,
                name=row.name,
                source_type=row.source_type,
                collector_id=row.collector_id,
                event_count=int(row.event_count or 0),
            )
            for row in source_rows
        ],
        categories=categories,
        event_types=event_types,
    )


@router.get("/{event_id}", response_model=EventDetail)
def event_detail(
    event_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("events.view")),
):
    event = db.scalar(
        select(SecurityEvent)
        .options(
            joinedload(SecurityEvent.source),
            joinedload(SecurityEvent.collector),
            joinedload(SecurityEvent.stream),
            joinedload(SecurityEvent.integrity),
        )
        .where(SecurityEvent.id == event_id)
    )
    if not event:
        raise api_error(404, "EVENT_NOT_FOUND", "Security event not found")
    base = list_item(event).model_dump()
    integrity = event.integrity
    return EventDetail(
        **base,
        source_port=event.source_port,
        destination_port=event.destination_port,
        action=event.action,
        process_name=event.process_name,
        process_id=event.process_id,
        session_id=event.session_id,
        raw_event=event.raw_event,
        normalized_data=event.normalized_data,
        parser_name=event.parser_name,
        parser_version=event.parser_version,
        ingestion_status=event.ingestion_status,
        stream_uuid=event.stream.stream_uuid,
        stream_name=event.stream.name,
        event_hash=integrity.event_hash if integrity else None,
        previous_hash=integrity.previous_hash if integrity else None,
        chain_hash=integrity.chain_hash if integrity else None,
        hash_algorithm=integrity.hash_algorithm if integrity else None,
        last_verified_at=integrity.last_verified_at if integrity else None,
    )
