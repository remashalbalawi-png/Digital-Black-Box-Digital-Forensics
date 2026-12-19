import json
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.api.collector_deps import authenticate_collector
from app.core.api_errors import api_error
from app.core.config import settings
from app.db.session import get_db
from app.domain.telemetry_types import DEVICE_COLLECTOR_TYPES
from app.models.telemetry import (
    Collector,
    CollectorHeartbeat,
    CollectorSource,
    EventIntegrity,
    IntegrityStream,
    LogSource,
    SecurityEvent,
)
from app.schemas.telemetry import EventIngestRequest, EventIngestResult, HeartbeatRequest, HeartbeatResult, CollectorEnrollmentRequest, CollectorEnrollmentResult, CollectorLinkedSourceOut
from app.services.integrity import (
    calculate_chain_hash,
    calculate_event_hash,
    create_checkpoint_if_due,
    utc_now,
    to_utc_naive,
)
from app.services.normalization import normalize_event
from app.services.collector_security import generate_collector_api_key, hash_collector_api_key, verify_enrollment_token
from app.services.detection import safe_process_event_for_detection

router = APIRouter(prefix="/ingest", tags=["Collector Ingestion"])


def event_origin_matches(existing: SecurityEvent, collector_id: int, source_id: int) -> bool:
    """Idempotent retries are valid only for the same authorized evidence origin."""
    return existing.collector_id == collector_id and existing.source_id == source_id


@router.post("/enroll", response_model=CollectorEnrollmentResult)
def enroll_collector(
    payload: CollectorEnrollmentRequest,
    db: Session = Depends(get_db),
):
    now = utc_now()
    matched = None
    for candidate in db.scalars(select(Collector).where(Collector.status != "DISABLED", Collector.collector_type.in_(DEVICE_COLLECTOR_TYPES))).all():
        metadata = dict(candidate.metadata_json or {})
        enrollment = metadata.get("_enrollment") or {}
        token_hash = enrollment.get("token_hash")
        expires_text = enrollment.get("expires_at")
        if not token_hash or not expires_text:
            continue
        try:
            expires_at = datetime.fromisoformat(expires_text)
        except (TypeError, ValueError):
            continue
        if expires_at < now:
            continue
        if verify_enrollment_token(payload.enrollment_token, token_hash):
            matched = candidate
            break

    if not matched:
        raise api_error(401, "ENROLLMENT_INVALID", "Enrollment token is invalid, expired, or already used")

    link = db.scalar(
        select(CollectorSource)
        .options(joinedload(CollectorSource.source))
        .where(
            CollectorSource.collector_id == matched.id,
            CollectorSource.enabled.is_(True),
            CollectorSource.is_primary.is_(True),
        )
        .order_by(CollectorSource.id)
    )
    if not link or not link.source or not link.source.is_active:
        raise api_error(409, "SOURCE_REQUIRED", "Collector does not have an active primary source")

    api_key = generate_collector_api_key()
    matched.authentication_identity = hash_collector_api_key(api_key)
    matched.hostname = payload.hostname or matched.hostname
    matched.ip_address = payload.ip_address or matched.ip_address
    matched.version = payload.version or matched.version

    # The endpoint reports its real machine identity during enrollment. Mirror it
    # to the primary Log Source so operators do not type duplicate hostname/IP/OS
    # values in two separate forms.
    if payload.hostname:
        link.source.hostname = payload.hostname
    if payload.ip_address:
        link.source.ip_address = payload.ip_address
    if payload.operating_system:
        link.source.operating_system = payload.operating_system
    source_metadata = dict(link.source.metadata_json or {})
    source_metadata["last_enrolled_at"] = now.isoformat(timespec="seconds")
    link.source.metadata_json = source_metadata

    metadata = dict(matched.metadata_json or {})
    metadata.pop("_enrollment", None)
    if payload.operating_system:
        metadata["operating_system"] = payload.operating_system
    metadata["enrolled_at"] = now.isoformat(timespec="seconds")
    matched.metadata_json = metadata
    matched.status = "UNKNOWN"
    db.commit()

    return CollectorEnrollmentResult(
        collector_uuid=matched.collector_uuid,
        source_uuid=link.source.source_uuid,
        api_key=api_key,
        collector_name=matched.name,
        source_name=link.source.name,
        server_time=now,
    )


def _collector_session(auth=Depends(authenticate_collector)):
    db, collector = auth
    try:
        yield db, collector
    finally:
        db.close()


@router.get("/sources", response_model=list[CollectorLinkedSourceOut])
def linked_sources(auth=Depends(_collector_session)):
    """Return only active sources authorized for the authenticated connector.

    This is used by external receiver processes such as the bundled SYSLOG
    bridge to map an incoming appliance IP to the correct evidence source.
    """
    db, collector = auth
    links = db.scalars(
        select(CollectorSource)
        .options(joinedload(CollectorSource.source))
        .where(
            CollectorSource.collector_id == collector.id,
            CollectorSource.enabled.is_(True),
        )
        .order_by(CollectorSource.id)
    ).all()
    return [
        CollectorLinkedSourceOut(
            source_uuid=link.source.source_uuid,
            name=link.source.name,
            source_type=link.source.source_type,
            hostname=link.source.hostname,
            ip_address=link.source.ip_address,
            is_active=link.source.is_active,
        )
        for link in links
        if link.source and link.source.is_active
    ]


@router.post("/events", response_model=EventIngestResult)
def ingest_event(
    payload: EventIngestRequest,
    auth=Depends(_collector_session),
):
    db, collector = auth

    estimated_size = len(json.dumps(payload.model_dump(mode="json"), ensure_ascii=False, default=str).encode("utf-8"))
    if estimated_size > settings.max_ingest_payload_bytes:
        raise api_error(413, "EVENT_TOO_LARGE", "Event payload exceeds the configured ingestion limit")

    source = db.scalar(select(LogSource).where(LogSource.source_uuid == payload.source_uuid))
    if not source or not source.is_active:
        raise api_error(404, "SOURCE_NOT_FOUND", "Active log source not found")

    link = db.scalar(
        select(CollectorSource).where(
            CollectorSource.collector_id == collector.id,
            CollectorSource.source_id == source.id,
            CollectorSource.enabled.is_(True),
        )
    )
    if not link:
        raise api_error(403, "SOURCE_NOT_LINKED", "This collector is not authorized for the requested source")

    event_uuid = payload.event_uuid or str(uuid.uuid4())
    existing = db.scalar(
        select(SecurityEvent)
        .options(joinedload(SecurityEvent.integrity), joinedload(SecurityEvent.stream))
        .where(SecurityEvent.event_uuid == event_uuid)
    )
    if existing and existing.integrity:
        if not event_origin_matches(existing, collector.id, source.id):
            raise api_error(409, "EVENT_UUID_CONFLICT", "Event UUID is already used by a different evidence origin")
        return EventIngestResult(
            accepted=True,
            duplicate=True,
            event_id=existing.id,
            event_uuid=existing.event_uuid,
            stream_uuid=existing.stream.stream_uuid,
            sequence_number=existing.integrity.sequence_number,
            event_hash=existing.integrity.event_hash,
            chain_hash=existing.integrity.chain_hash,
            received_timestamp=existing.received_timestamp,
        )

    # One stream per source in the current design. Locking this row serializes
    # sequence allocation and hash-chain updates under concurrent ingestion.
    stream = db.scalar(
        select(IntegrityStream)
        .where(IntegrityStream.source_id == source.id, IntegrityStream.status == "ACTIVE")
        .order_by(IntegrityStream.id)
        .with_for_update()
    )
    if not stream:
        raise api_error(409, "STREAM_NOT_AVAILABLE", "No writable integrity stream is configured for this source")

    normalized = normalize_event(source.source_type, payload.model_dump())
    received_at = utc_now()
    event = SecurityEvent(
        event_uuid=event_uuid,
        source_id=source.id,
        collector_id=collector.id,
        stream_id=stream.id,
        event_type=normalized["event_type"],
        category=normalized["category"],
        severity=normalized["severity"],
        severity_score=normalized["severity_score"],
        hostname=normalized["hostname"] or source.hostname,
        username=normalized["username"],
        source_ip=normalized["source_ip"],
        source_port=normalized["source_port"],
        destination_ip=normalized["destination_ip"],
        destination_port=normalized["destination_port"],
        action=normalized["action"],
        process_name=normalized["process_name"],
        process_id=normalized["process_id"],
        session_id=normalized["session_id"],
        original_timestamp=to_utc_naive(payload.original_timestamp),
        received_timestamp=received_at,
        raw_event=payload.raw_event,
        normalized_data=normalized["normalized_data"],
        parser_name=normalized["parser_name"],
        parser_version=normalized["parser_version"],
        ingestion_status="STORED",
    )

    sequence_number = int(stream.current_sequence or 0) + 1
    protected_values = {
        "event_uuid": event.event_uuid,
        "source_uuid": source.source_uuid,
        "collector_uuid": collector.collector_uuid,
        "stream_uuid": stream.stream_uuid,
        "event_type": event.event_type,
        "category": event.category,
        "severity": event.severity,
        "severity_score": event.severity_score,
        "hostname": event.hostname,
        "username": event.username,
        "source_ip": event.source_ip,
        "source_port": event.source_port,
        "destination_ip": event.destination_ip,
        "destination_port": event.destination_port,
        "action": event.action,
        "process_name": event.process_name,
        "process_id": event.process_id,
        "session_id": event.session_id,
        "original_timestamp": event.original_timestamp,
        "received_timestamp": event.received_timestamp,
        "raw_event": event.raw_event,
        "normalized_data": event.normalized_data,
        "parser_name": event.parser_name,
        "parser_version": event.parser_version,
        "ingestion_status": event.ingestion_status,
    }
    event_hash = calculate_event_hash(protected_values)
    previous_hash = stream.last_chain_hash
    chain_hash = calculate_chain_hash(sequence_number, event_hash, previous_hash)

    try:
        db.add(event)
        db.flush()
        integrity = EventIntegrity(
            event_id=event.id,
            stream_id=stream.id,
            sequence_number=sequence_number,
            hash_algorithm="SHA-256",
            event_hash=event_hash,
            previous_hash=previous_hash,
            chain_hash=chain_hash,
            verification_status="UNVERIFIED",
        )
        db.add(integrity)
        stream.current_sequence = sequence_number
        stream.last_chain_hash = chain_hash
        source.last_event_at = received_at
        collector.last_seen_at = received_at
        if collector.status != "DEGRADED":
            collector.status = "ONLINE"
        create_checkpoint_if_due(db, stream, settings.checkpoint_interval_events)
        db.commit()
        # Correlation/detection is secondary analysis. The preserved evidence is
        # committed first so a detector failure can never reject or mutate it.
        safe_process_event_for_detection(db, event.id)
    except IntegrityError:
        db.rollback()
        # If a retry raced with the original request, return the stored event.
        existing = db.scalar(
            select(SecurityEvent)
            .options(joinedload(SecurityEvent.integrity), joinedload(SecurityEvent.stream))
            .where(SecurityEvent.event_uuid == event_uuid)
        )
        if existing and existing.integrity:
            if not event_origin_matches(existing, collector.id, source.id):
                raise api_error(409, "EVENT_UUID_CONFLICT", "Event UUID is already used by a different evidence origin")
            return EventIngestResult(
                accepted=True,
                duplicate=True,
                event_id=existing.id,
                event_uuid=existing.event_uuid,
                stream_uuid=existing.stream.stream_uuid,
                sequence_number=existing.integrity.sequence_number,
                event_hash=existing.integrity.event_hash,
                chain_hash=existing.integrity.chain_hash,
                received_timestamp=existing.received_timestamp,
            )
        raise api_error(409, "INGEST_CONFLICT", "Event ingestion conflicted with another request")

    return EventIngestResult(
        accepted=True,
        duplicate=False,
        event_id=event.id,
        event_uuid=event.event_uuid,
        stream_uuid=stream.stream_uuid,
        sequence_number=sequence_number,
        event_hash=event_hash,
        chain_hash=chain_hash,
        received_timestamp=received_at,
    )


@router.post("/heartbeat", response_model=HeartbeatResult)
def collector_heartbeat(
    payload: HeartbeatRequest,
    auth=Depends(_collector_session),
):
    db, collector = auth
    now = utc_now()
    heartbeat = CollectorHeartbeat(
        collector_id=collector.id,
        heartbeat_time=now,
        status=payload.status,
        events_per_minute=payload.events_per_minute,
        queue_size=payload.queue_size,
        cpu_usage=payload.cpu_usage,
        memory_usage=payload.memory_usage,
        disk_usage=payload.disk_usage,
        details=payload.details,
    )
    collector.last_seen_at = now
    collector.status = payload.status
    if payload.hostname:
        collector.hostname = payload.hostname
    if payload.ip_address:
        collector.ip_address = payload.ip_address
    if payload.version:
        collector.version = payload.version

    primary_link = db.scalar(
        select(CollectorSource)
        .options(joinedload(CollectorSource.source))
        .where(
            CollectorSource.collector_id == collector.id,
            CollectorSource.enabled.is_(True),
            CollectorSource.is_primary.is_(True),
        )
        .order_by(CollectorSource.id)
    )
    if primary_link and primary_link.source:
        source = primary_link.source
        if payload.hostname:
            source.hostname = payload.hostname
        if payload.ip_address:
            source.ip_address = payload.ip_address
        if payload.operating_system:
            source.operating_system = payload.operating_system

    db.add(heartbeat)
    db.commit()
    return HeartbeatResult(collector_uuid=collector.collector_uuid, status=collector.status, server_time=now)
