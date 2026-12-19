from datetime import datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.config import settings
from app.db.session import get_db
from app.models.rbac import User
from app.models.cases import InvestigationCase
from app.models.telemetry import Collector, EventIntegrity, LogSource, SecurityEvent

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary")
def summary(db: Session = Depends(get_db), _: User = Depends(require_permission("dashboard.view"))):
    now = datetime.utcnow()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    hour_ago = now - timedelta(hours=1)
    offline_cutoff = now - timedelta(seconds=settings.collector_offline_seconds)

    users_total = db.scalar(select(func.count(User.id))) or 0
    users_active = db.scalar(select(func.count(User.id)).where(User.is_active.is_(True))) or 0
    collectors_total = db.scalar(select(func.count(Collector.id))) or 0
    sources_total = db.scalar(select(func.count(LogSource.id))) or 0
    sources_active = db.scalar(select(func.count(LogSource.id)).where(LogSource.is_active.is_(True))) or 0
    events_total = db.scalar(select(func.count(SecurityEvent.id))) or 0
    events_today = db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.received_timestamp >= today)) or 0
    events_last_hour = db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.received_timestamp >= hour_ago)) or 0
    critical_events = db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.severity == "CRITICAL")) or 0
    file_events = db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.category == "FILE_SYSTEM")) or 0
    authentication_events = db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.category == "AUTHENTICATION")) or 0
    integrity_invalid = db.scalar(select(func.count(EventIntegrity.id)).where(EventIntegrity.verification_status == "INVALID")) or 0
    integrity_unverified = db.scalar(select(func.count(EventIntegrity.id)).where(EventIntegrity.verification_status == "UNVERIFIED")) or 0
    integrity_valid = db.scalar(select(func.count(EventIntegrity.id)).where(EventIntegrity.verification_status == "VALID")) or 0
    open_cases = db.scalar(select(func.count(InvestigationCase.id)).where(InvestigationCase.status.notin_(["CLOSED", "ARCHIVED"]))) or 0

    collectors_degraded = db.scalar(select(func.count(Collector.id)).where(Collector.status == "DEGRADED")) or 0
    collectors_online = db.scalar(
        select(func.count(Collector.id)).where(
            Collector.status.notin_(["DISABLED", "DEGRADED"]),
            Collector.last_seen_at.is_not(None),
            Collector.last_seen_at >= offline_cutoff,
        )
    ) or 0
    collectors_offline = db.scalar(
        select(func.count(Collector.id)).where(
            Collector.status.notin_(["DISABLED", "DEGRADED"]),
            ((Collector.last_seen_at.is_(None)) | (Collector.last_seen_at < offline_cutoff)),
        )
    ) or 0

    severity_rows = db.execute(
        select(SecurityEvent.severity, func.count(SecurityEvent.id)).group_by(SecurityEvent.severity)
    ).all()
    events_by_severity = {key: 0 for key in ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]}
    for severity, count_value in severity_rows:
        events_by_severity[str(severity or "INFO")] = int(count_value)

    category_rows = db.execute(
        select(SecurityEvent.category, func.count(SecurityEvent.id)).group_by(SecurityEvent.category)
    ).all()
    events_by_category = {}
    for category, count_value in category_rows:
        events_by_category[str(category or "GENERAL")] = int(count_value)

    recent_source_rows = db.execute(
        select(LogSource.name, LogSource.source_type, LogSource.last_event_at)
        .order_by(LogSource.last_event_at.desc())
        .limit(6)
    ).all()
    recent_sources = [
        {"name": row[0], "source_type": row[1], "last_event_at": row[2]}
        for row in recent_source_rows
    ]

    recent_event_rows = db.execute(
        select(
            SecurityEvent.id,
            SecurityEvent.event_type,
            SecurityEvent.category,
            SecurityEvent.severity,
            SecurityEvent.hostname,
            SecurityEvent.username,
            SecurityEvent.action,
            SecurityEvent.received_timestamp,
        )
        .order_by(SecurityEvent.received_timestamp.desc(), SecurityEvent.id.desc())
        .limit(8)
    ).all()
    recent_events = [
        {
            "id": int(row[0]),
            "event_type": row[1],
            "category": row[2],
            "severity": row[3],
            "hostname": row[4],
            "username": row[5],
            "action": row[6],
            "received_timestamp": row[7],
        }
        for row in recent_event_rows
    ]

    top_host_rows = db.execute(
        select(SecurityEvent.hostname, func.count(SecurityEvent.id).label("event_count"))
        .where(SecurityEvent.hostname.is_not(None), SecurityEvent.hostname != "")
        .group_by(SecurityEvent.hostname)
        .order_by(func.count(SecurityEvent.id).desc())
        .limit(6)
    ).all()
    top_hosts = [{"hostname": row[0], "count": int(row[1])} for row in top_host_rows]

    # Keep this database-portable: twelve two-hour buckets are counted with
    # normal timestamp predicates rather than vendor-specific date functions.
    activity_24h = []
    start_24h = now - timedelta(hours=24)
    for index in range(12):
        bucket_start = start_24h + timedelta(hours=index * 2)
        bucket_end = bucket_start + timedelta(hours=2)
        count_value = db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.received_timestamp >= bucket_start,
                SecurityEvent.received_timestamp < bucket_end,
            )
        ) or 0
        activity_24h.append({
            "label": bucket_start.strftime("%H:%M"),
            "count": int(count_value),
        })

    return {
        "users_total": int(users_total),
        "users_active": int(users_active),
        "collectors": int(collectors_total),
        "log_sources": int(sources_total),
        "security_events": int(events_total),
        "open_cases": int(open_cases),
        "integrity_issues": int(integrity_invalid),
        "events_total": int(events_total),
        "events_today": int(events_today),
        "events_last_hour": int(events_last_hour),
        "critical_events": int(critical_events),
        "file_events": int(file_events),
        "authentication_events": int(authentication_events),
        "collectors_total": int(collectors_total),
        "collectors_online": int(collectors_online),
        "collectors_offline": int(collectors_offline),
        "collectors_degraded": int(collectors_degraded),
        "sources_total": int(sources_total),
        "sources_active": int(sources_active),
        "integrity_invalid": int(integrity_invalid),
        "integrity_unverified": int(integrity_unverified),
        "integrity_valid": int(integrity_valid),
        "events_by_severity": events_by_severity,
        "events_by_category": events_by_category,
        "activity_24h": activity_24h,
        "top_hosts": top_hosts,
        "recent_events": recent_events,
        "recent_sources": recent_sources,
    }
