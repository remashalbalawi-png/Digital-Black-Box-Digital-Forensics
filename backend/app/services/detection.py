from __future__ import annotations

import fnmatch
import logging
import uuid
from datetime import datetime, timedelta
from pathlib import PureWindowsPath
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models.detection import (
    BehaviorBaseline,
    DetectionRule,
    IncidentEvent,
    IncidentRuleHit,
    SecurityIncident,
    SensitiveAsset,
)
from app.models.telemetry import SecurityEvent
from app.services.normalization import derive_activity_target

logger = logging.getLogger(__name__)

DEFAULT_RULES = [
    {
        "code": "FAILED_LOGIN_BURST",
        "name": "Repeated failed logons",
        "description": "Multiple failed interactive logons for the same user or endpoint in a short window.",
        "rule_type": "AUTHENTICATION",
        "severity": "HIGH",
        "risk_score": 55,
        "config": {"window_minutes": 5, "threshold": 5},
    },
    {
        "code": "FAILED_THEN_SUCCESS",
        "name": "Failed logons followed by success",
        "description": "A successful logon after repeated failures can indicate password guessing or credential abuse.",
        "rule_type": "AUTHENTICATION",
        "severity": "HIGH",
        "risk_score": 45,
        "config": {"window_minutes": 10, "failed_threshold": 3},
    },
    {
        "code": "UNUSUAL_DEVICE_LOGIN",
        "name": "Logon from unusual device",
        "description": "The user logged on to an endpoint that is not present in the learned historical baseline.",
        "rule_type": "BASELINE",
        "severity": "MEDIUM",
        "risk_score": 25,
        "config": {"minimum_samples": 3},
    },
    {
        "code": "UNUSUAL_LOGIN_HOUR",
        "name": "Logon outside usual hours",
        "description": "The user logged on outside the learned historical hour range.",
        "rule_type": "BASELINE",
        "severity": "MEDIUM",
        "risk_score": 15,
        "config": {"minimum_samples": 5, "tolerance_hours": 2},
    },
    {
        "code": "SENSITIVE_FILE_ACCESS",
        "name": "Sensitive asset activity",
        "description": "A monitored sensitive file or folder was opened, modified, renamed, or deleted.",
        "rule_type": "FILE_SYSTEM",
        "severity": "HIGH",
        "risk_score": 30,
        "config": {"window_minutes": 15},
    },
    {
        "code": "LOGIN_TO_SENSITIVE_DATA",
        "name": "Logon followed by sensitive file activity",
        "description": "Sensitive data activity occurred shortly after an interactive logon on the same endpoint.",
        "rule_type": "CORRELATION",
        "severity": "HIGH",
        "risk_score": 20,
        "config": {"window_minutes": 15},
    },
    {
        "code": "NETWORK_AFTER_SENSITIVE_ACTIVITY",
        "name": "Network change after sensitive activity",
        "description": "A network state change occurred shortly after activity on a sensitive asset.",
        "rule_type": "CORRELATION",
        "severity": "MEDIUM",
        "risk_score": 20,
        "config": {"window_minutes": 15},
    },
]

AUTH_SUCCESS_TYPES = {"USER_LOGON", "REMOTE_USER_LOGON", "USER_UNLOCKED"}
AUTH_FAILURE_TYPES = {"USER_LOGON_FAILED", "REMOTE_USER_LOGON_FAILED", "USER_UNLOCK_FAILED"}
FILE_TYPES = {"FILE_OPENED", "FILE_MODIFIED", "FILE_RENAMED", "FILE_DELETED", "FILE_CREATED"}
NETWORK_TYPES = {"NETWORK_CONNECTED", "NETWORK_DISCONNECTED", "NETWORK_CHANGED", "IP_CHANGED"}


def event_time(event: SecurityEvent) -> datetime:
    return event.original_timestamp or event.received_timestamp or datetime.utcnow()


def ensure_default_rules(db: Session) -> None:
    existing = {row.code for row in db.scalars(select(DetectionRule)).all()}
    changed = False
    for item in DEFAULT_RULES:
        if item["code"] in existing:
            continue
        db.add(DetectionRule(**item, is_enabled=True))
        changed = True
    if changed:
        db.flush()


def _enabled_rules(db: Session) -> dict[str, DetectionRule]:
    ensure_default_rules(db)
    return {row.code: row for row in db.scalars(select(DetectionRule).where(DetectionRule.is_enabled.is_(True))).all()}


def _path_for_event(event: SecurityEvent) -> str | None:
    data = event.normalized_data or {}
    for key in ("path", "new_path", "ObjectName", "object_name", "old_path"):
        value = data.get(key)
        if value:
            return str(value)
    return None


def _match_sensitive_asset(db: Session, path: str | None) -> SensitiveAsset | None:
    if not path:
        return None
    candidate = path.replace("/", "\\")
    low = candidate.lower()
    for asset in db.scalars(select(SensitiveAsset).where(SensitiveAsset.is_active.is_(True)).order_by(SensitiveAsset.risk_score.desc())).all():
        pattern = (asset.pattern or "").replace("/", "\\")
        p_low = pattern.lower()
        if asset.match_type == "PATH_PREFIX" and low.startswith(p_low.rstrip("\\") + "\\"):
            return asset
        if asset.match_type == "PATH_PREFIX" and low == p_low.rstrip("\\"):
            return asset
        if asset.match_type == "FILENAME" and PureWindowsPath(candidate).name.lower() == PureWindowsPath(pattern).name.lower():
            return asset
        if asset.match_type == "GLOB" and fnmatch.fnmatch(low, p_low):
            return asset
    return None


def _recent_events(db: Session, event: SecurityEvent, minutes: int, types: set[str] | None = None) -> list[SecurityEvent]:
    since = event_time(event) - timedelta(minutes=minutes)
    stmt = select(SecurityEvent).where(
        SecurityEvent.id != event.id,
        func.coalesce(SecurityEvent.original_timestamp, SecurityEvent.received_timestamp) >= since,
        func.coalesce(SecurityEvent.original_timestamp, SecurityEvent.received_timestamp) <= event_time(event),
    )
    if event.hostname:
        stmt = stmt.where(SecurityEvent.hostname == event.hostname)
    if event.username:
        stmt = stmt.where(or_(SecurityEvent.username == event.username, SecurityEvent.username.is_(None)))
    if types:
        stmt = stmt.where(SecurityEvent.event_type.in_(types))
    return db.scalars(stmt.order_by(SecurityEvent.id.desc()).limit(100)).all()


def _baseline_for_user(db: Session, username: str | None) -> BehaviorBaseline | None:
    if not username:
        return None
    return db.scalar(select(BehaviorBaseline).where(BehaviorBaseline.subject_type == "USER", BehaviorBaseline.subject_key == username))


def rebuild_user_baseline(db: Session, username: str, days: int = 30) -> BehaviorBaseline:
    since = datetime.utcnow() - timedelta(days=days)
    rows = db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.username == username,
            SecurityEvent.event_type.in_(AUTH_SUCCESS_TYPES),
            SecurityEvent.received_timestamp >= since,
        ).order_by(SecurityEvent.received_timestamp.asc())
    ).all()
    hosts = sorted({row.hostname for row in rows if row.hostname})
    hours = [event_time(row).hour for row in rows]
    start_hour = min(hours) if hours else None
    end_hour = max(hours) if hours else None
    baseline = _baseline_for_user(db, username)
    if not baseline:
        baseline = BehaviorBaseline(subject_type="USER", subject_key=username)
        db.add(baseline)
    baseline.sample_count = len(rows)
    baseline.known_hosts = hosts
    baseline.known_networks = baseline.known_networks or []
    baseline.usual_start_hour = start_hour
    baseline.usual_end_hour = end_hour
    baseline.calculated_at = datetime.utcnow()
    baseline.metadata_json = {"window_days": days, "source": "security_events"}
    db.flush()
    return baseline


def rebuild_all_baselines(db: Session, days: int = 30) -> int:
    usernames = db.scalars(
        select(SecurityEvent.username).where(
            SecurityEvent.username.is_not(None),
            SecurityEvent.username != "",
            SecurityEvent.event_type.in_(AUTH_SUCCESS_TYPES),
        ).distinct()
    ).all()
    for username in usernames:
        rebuild_user_baseline(db, username, days=days)
    return len(usernames)


def _severity_from_score(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def _incident_title(reasons: list[str]) -> str:
    if any("FAILED_THEN_SUCCESS" in reason for reason in reasons):
        return "Suspicious authentication sequence"
    if any("SENSITIVE_FILE_ACCESS" in reason for reason in reasons):
        return "Suspicious sensitive data activity"
    if any("FAILED_LOGIN_BURST" in reason for reason in reasons):
        return "Repeated failed authentication attempts"
    return "Correlated suspicious activity"


def _next_incident_number(db: Session) -> str:
    prefix = datetime.utcnow().strftime("INC-%Y-")
    last = db.scalar(select(SecurityIncident.incident_number).where(SecurityIncident.incident_number.like(prefix + "%")).order_by(SecurityIncident.id.desc()).limit(1))
    number = 1
    if last:
        try:
            number = int(last.rsplit("-", 1)[1]) + 1
        except Exception:
            number = 1
    return prefix + f"{number:04d}"


def _link_event(db: Session, incident: SecurityIncident, event: SecurityEvent, score: int, reason: str) -> None:
    existing = db.scalar(select(IncidentEvent).where(IncidentEvent.incident_id == incident.id, IncidentEvent.event_id == event.id))
    if not existing:
        db.add(IncidentEvent(incident_id=incident.id, event_id=event.id, contribution_score=max(0, min(100, score)), reason=reason[:1000]))


def _add_rule_hit(db: Session, incident: SecurityIncident, code: str, event_id: int | None, score: int, details: dict[str, Any]) -> None:
    duplicate = db.scalar(select(IncidentRuleHit.id).where(IncidentRuleHit.incident_id == incident.id, IncidentRuleHit.rule_code == code, IncidentRuleHit.event_id == event_id))
    if duplicate:
        return
    db.add(IncidentRuleHit(incident_id=incident.id, rule_code=code, event_id=event_id, score=score, details=details))


def process_event_for_detection(db: Session, event_id: int) -> int | None:
    event = db.get(SecurityEvent, event_id)
    if not event:
        return None
    rules = _enabled_rules(db)
    detections: list[tuple[str, int, str, dict[str, Any]]] = []
    related: list[tuple[SecurityEvent, int, str]] = []
    now = event_time(event)

    if event.event_type in AUTH_FAILURE_TYPES and "FAILED_LOGIN_BURST" in rules:
        rule = rules["FAILED_LOGIN_BURST"]
        cfg = rule.config or {}
        window = int(cfg.get("window_minutes", 5))
        threshold = int(cfg.get("threshold", 5))
        recent = [e for e in _recent_events(db, event, window, AUTH_FAILURE_TYPES) if (not event.username or e.username == event.username)]
        count = len(recent) + 1
        if count >= threshold:
            detections.append((rule.code, rule.risk_score, f"{count} failed logons within {window} minutes", {"count": count, "window_minutes": window}))
            related.extend((e, 5, "Failed authentication in burst") for e in recent[:threshold-1])

    if event.event_type in AUTH_SUCCESS_TYPES:
        if "FAILED_THEN_SUCCESS" in rules:
            rule = rules["FAILED_THEN_SUCCESS"]
            cfg = rule.config or {}
            window = int(cfg.get("window_minutes", 10))
            threshold = int(cfg.get("failed_threshold", 3))
            recent_failed = [e for e in _recent_events(db, event, window, AUTH_FAILURE_TYPES) if (not event.username or e.username == event.username)]
            if len(recent_failed) >= threshold:
                detections.append((rule.code, rule.risk_score, f"Successful logon after {len(recent_failed)} failures", {"failed_count": len(recent_failed), "window_minutes": window}))
                related.extend((e, 5, "Failed authentication before success") for e in recent_failed[:10])

        baseline = _baseline_for_user(db, event.username)
        if baseline and "UNUSUAL_DEVICE_LOGIN" in rules:
            rule = rules["UNUSUAL_DEVICE_LOGIN"]
            minimum = int((rule.config or {}).get("minimum_samples", 3))
            if baseline.sample_count >= minimum and event.hostname and event.hostname not in (baseline.known_hosts or []):
                detections.append((rule.code, rule.risk_score, f"Logon from new endpoint {event.hostname}", {"known_hosts": baseline.known_hosts or [], "hostname": event.hostname}))
        if baseline and "UNUSUAL_LOGIN_HOUR" in rules and baseline.usual_start_hour is not None and baseline.usual_end_hour is not None:
            rule = rules["UNUSUAL_LOGIN_HOUR"]
            minimum = int((rule.config or {}).get("minimum_samples", 5))
            tolerance = int((rule.config or {}).get("tolerance_hours", 2))
            if baseline.sample_count >= minimum:
                hour = now.hour
                if hour < max(0, baseline.usual_start_hour - tolerance) or hour > min(23, baseline.usual_end_hour + tolerance):
                    detections.append((rule.code, rule.risk_score, f"Logon at unusual hour {hour:02d}:00", {"usual_start_hour": baseline.usual_start_hour, "usual_end_hour": baseline.usual_end_hour, "observed_hour": hour}))

    sensitive_asset = None
    if event.event_type in FILE_TYPES:
        sensitive_asset = _match_sensitive_asset(db, _path_for_event(event))
        if sensitive_asset and "SENSITIVE_FILE_ACCESS" in rules:
            rule = rules["SENSITIVE_FILE_ACCESS"]
            action_bonus = {"FILE_OPENED": 0, "FILE_CREATED": 5, "FILE_MODIFIED": 10, "FILE_RENAMED": 10, "FILE_DELETED": 20}.get(event.event_type, 0)
            score = min(100, max(rule.risk_score, sensitive_asset.risk_score) + action_bonus)
            detections.append((rule.code, score, f"{event.event_type} on sensitive asset {sensitive_asset.name}", {"asset_id": sensitive_asset.id, "asset_name": sensitive_asset.name, "path": _path_for_event(event)}))
            if "LOGIN_TO_SENSITIVE_DATA" in rules:
                corr_rule = rules["LOGIN_TO_SENSITIVE_DATA"]
                window = int((corr_rule.config or {}).get("window_minutes", 15))
                logons = _recent_events(db, event, window, AUTH_SUCCESS_TYPES)
                if logons:
                    detections.append((corr_rule.code, corr_rule.risk_score, "Sensitive asset activity shortly after logon", {"logon_event_id": logons[0].id, "window_minutes": window}))
                    related.append((logons[0], corr_rule.risk_score, "Correlated preceding logon"))

    if event.event_type in NETWORK_TYPES and "NETWORK_AFTER_SENSITIVE_ACTIVITY" in rules:
        rule = rules["NETWORK_AFTER_SENSITIVE_ACTIVITY"]
        window = int((rule.config or {}).get("window_minutes", 15))
        recent_files = _recent_events(db, event, window, FILE_TYPES)
        matched = None
        for item in recent_files:
            if _match_sensitive_asset(db, _path_for_event(item)):
                matched = item
                break
        if matched:
            detections.append((rule.code, rule.risk_score, "Network state changed after sensitive file activity", {"sensitive_event_id": matched.id, "window_minutes": window}))
            related.append((matched, rule.risk_score, "Sensitive activity preceding network change"))

    if not detections:
        if event.event_type in AUTH_SUCCESS_TYPES and event.username:
            rebuild_user_baseline(db, event.username)
        # Persist lazily seeded default rules/baseline updates even when the
        # current event is not suspicious enough to create an incident.
        db.commit()
        return None

    total_score = min(100, sum(item[1] for item in detections))
    threshold = 50
    if total_score < threshold:
        if event.event_type in AUTH_SUCCESS_TYPES and event.username:
            rebuild_user_baseline(db, event.username)
        db.commit()
        return None

    detection_key = f"{(event.username or '-').lower()}|{(event.hostname or '-').lower()}"
    active_since = now - timedelta(minutes=30)
    incident = db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.detection_key == detection_key,
            SecurityIncident.status.in_(["OPEN", "INVESTIGATING"]),
            SecurityIncident.last_seen_at >= active_since,
        ).order_by(SecurityIncident.id.desc()).limit(1)
    )
    reasons = [item[0] for item in detections]
    if not incident:
        incident = SecurityIncident(
            incident_uuid=str(uuid.uuid4()),
            incident_number=_next_incident_number(db),
            title=_incident_title(reasons),
            summary="; ".join(item[2] for item in detections),
            status="OPEN",
            severity=_severity_from_score(total_score),
            risk_score=total_score,
            username=event.username,
            hostname=event.hostname,
            source_id=event.source_id,
            collector_id=event.collector_id,
            detection_key=detection_key,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(incident)
        db.flush()
    else:
        incident.last_seen_at = max(incident.last_seen_at, now)
        incident.first_seen_at = min(incident.first_seen_at, now)
        incident.risk_score = min(100, max(incident.risk_score, total_score))
        incident.severity = _severity_from_score(incident.risk_score)
        combined = [value for value in [incident.summary] + [item[2] for item in detections] if value]
        incident.summary = "; ".join(dict.fromkeys(combined))[:4000]

    _link_event(db, incident, event, total_score, "; ".join(item[2] for item in detections))
    for related_event, contribution, reason in related:
        _link_event(db, incident, related_event, contribution, reason)
    for code, score, reason, details in detections:
        _add_rule_hit(db, incident, code, event.id, score, {**details, "reason": reason})

    if event.event_type in AUTH_SUCCESS_TYPES and event.username:
        rebuild_user_baseline(db, event.username)
    db.commit()
    return incident.id


def safe_process_event_for_detection(db: Session, event_id: int) -> None:
    try:
        process_event_for_detection(db, event_id)
    except Exception:
        db.rollback()
        logger.exception("Detection processing failed for event_id=%s", event_id)
