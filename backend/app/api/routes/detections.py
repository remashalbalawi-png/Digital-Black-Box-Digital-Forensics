import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import require_permission
from app.core.api_errors import api_error
from app.db.session import get_db
from app.models.cases import CaseEvent, InvestigationCase
from app.models.detection import (
    BehaviorBaseline,
    DetectionRule,
    IncidentEvent,
    IncidentRuleHit,
    SecurityIncident,
    SensitiveAsset,
)
from app.models.rbac import User
from app.models.telemetry import SecurityEvent
from app.schemas.common import MessageResponse
from app.schemas.detection import (
    BaselineOut,
    DetectionRuleOut,
    DetectionRuleUpdate,
    DetectionSummary,
    IncidentCaseLink,
    IncidentDetail,
    IncidentEventOut,
    IncidentStatusUpdate,
    IncidentSummary,
    RuleHitOut,
    SensitiveAssetCreate,
    SensitiveAssetOut,
    SensitiveAssetUpdate,
)
from app.services.audit import add_audit_log
from app.services.custody import add_custody_record
from app.services.detection import ensure_default_rules, rebuild_all_baselines
from app.services.normalization import derive_activity_target

router = APIRouter(prefix="/detections", tags=["Correlation & Detection"])


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _incident_summary(db: Session, row: SecurityIncident) -> IncidentSummary:
    event_count = db.scalar(select(func.count(IncidentEvent.id)).where(IncidentEvent.incident_id == row.id)) or 0
    rule_count = db.scalar(select(func.count(func.distinct(IncidentRuleHit.rule_code))).where(IncidentRuleHit.incident_id == row.id)) or 0
    return IncidentSummary(
        id=row.id,
        incident_number=row.incident_number,
        title=row.title,
        status=row.status,
        severity=row.severity,
        risk_score=row.risk_score,
        username=row.username,
        hostname=row.hostname,
        case_id=row.case_id,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        event_count=int(event_count),
        rule_count=int(rule_count),
    )


@router.get("/summary", response_model=DetectionSummary)
def detection_summary(db: Session = Depends(get_db), _: User = Depends(require_permission("detections.view"))):
    since = utc_now() - timedelta(hours=24)
    active = db.scalar(select(func.count(SecurityIncident.id)).where(SecurityIncident.status.in_(["OPEN", "INVESTIGATING", "CONTAINED"]))) or 0
    critical = db.scalar(select(func.count(SecurityIncident.id)).where(SecurityIncident.severity == "CRITICAL", SecurityIncident.status.notin_(["RESOLVED", "FALSE_POSITIVE"]))) or 0
    high = db.scalar(select(func.count(SecurityIncident.id)).where(SecurityIncident.severity == "HIGH", SecurityIncident.status.notin_(["RESOLVED", "FALSE_POSITIVE"]))) or 0
    recent = db.scalar(select(func.count(SecurityIncident.id)).where(SecurityIncident.created_at >= since)) or 0
    ensure_default_rules(db)
    enabled_rules = db.scalar(select(func.count(DetectionRule.id)).where(DetectionRule.is_enabled.is_(True))) or 0
    assets = db.scalar(select(func.count(SensitiveAsset.id)).where(SensitiveAsset.is_active.is_(True))) or 0
    db.commit()
    return DetectionSummary(active_incidents=int(active), critical_incidents=int(critical), high_incidents=int(high), incidents_last_24h=int(recent), enabled_rules=int(enabled_rules), sensitive_assets=int(assets))


@router.get("/incidents", response_model=list[IncidentSummary])
def list_incidents(
    q: str | None = Query(default=None, max_length=255),
    incident_status: str | None = Query(default=None, alias="status", max_length=30),
    severity: str | None = Query(default=None, max_length=20),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("detections.view")),
):
    filters = []
    if q and q.strip():
        needle = f"%{q.strip()}%"
        filters.append(or_(SecurityIncident.incident_number.like(needle), SecurityIncident.title.like(needle), SecurityIncident.username.like(needle), SecurityIncident.hostname.like(needle)))
    if incident_status:
        filters.append(SecurityIncident.status == incident_status.strip().upper())
    if severity:
        filters.append(SecurityIncident.severity == severity.strip().upper())
    rows = db.scalars(select(SecurityIncident).where(*filters).order_by(SecurityIncident.last_seen_at.desc(), SecurityIncident.id.desc()).limit(limit)).all()
    return [_incident_summary(db, row) for row in rows]


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
def incident_detail(incident_id: int, db: Session = Depends(get_db), _: User = Depends(require_permission("detections.view"))):
    incident = db.get(SecurityIncident, incident_id)
    if not incident:
        raise api_error(404, "INCIDENT_NOT_FOUND", "Security incident not found")
    links = db.scalars(
        select(IncidentEvent)
        .options(joinedload(IncidentEvent.event).joinedload(SecurityEvent.source))
        .where(IncidentEvent.incident_id == incident.id)
        .order_by(func.coalesce(SecurityEvent.original_timestamp, SecurityEvent.received_timestamp).asc(), IncidentEvent.id.asc())
        .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
    ).unique().all()
    hits = db.scalars(select(IncidentRuleHit).where(IncidentRuleHit.incident_id == incident.id).order_by(IncidentRuleHit.created_at.asc(), IncidentRuleHit.id.asc())).all()
    base = _incident_summary(db, incident).model_dump()
    return IncidentDetail(
        **base,
        summary=incident.summary,
        events=[IncidentEventOut(
            event_id=link.event.id,
            event_type=link.event.event_type,
            category=link.event.category,
            severity=link.event.severity,
            hostname=link.event.hostname,
            username=link.event.username,
            action=link.event.action,
            activity_target=derive_activity_target(link.event.source.source_type, link.event.event_type, link.event.normalized_data, process_name=link.event.process_name, source_ip=link.event.source_ip, destination_ip=link.event.destination_ip),
            original_timestamp=link.event.original_timestamp,
            received_timestamp=link.event.received_timestamp,
            contribution_score=link.contribution_score,
            reason=link.reason,
        ) for link in links],
        rule_hits=[RuleHitOut(id=hit.id, rule_code=hit.rule_code, event_id=hit.event_id, score=hit.score, details=hit.details, created_at=hit.created_at) for hit in hits],
    )


@router.patch("/incidents/{incident_id}", response_model=IncidentSummary)
def update_incident(incident_id: int, payload: IncidentStatusUpdate, request: Request, db: Session = Depends(get_db), actor: User = Depends(require_permission("detections.manage"))):
    incident = db.get(SecurityIncident, incident_id)
    if not incident:
        raise api_error(404, "INCIDENT_NOT_FOUND", "Security incident not found")
    before = incident.status
    incident.status = payload.status
    add_audit_log(db, action="INCIDENT_STATUS_UPDATED", user_id=actor.id, resource_type="security_incident", resource_id=str(incident.id), request=request, details={"before": before, "after": payload.status})
    db.commit()
    return _incident_summary(db, incident)


@router.post("/incidents/{incident_id}/case", response_model=MessageResponse)
def create_or_link_case(incident_id: int, request: Request, payload: IncidentCaseLink | None = None, db: Session = Depends(get_db), actor: User = Depends(require_permission("cases.create"))):
    incident = db.get(SecurityIncident, incident_id)
    if not incident:
        raise api_error(404, "INCIDENT_NOT_FOUND", "Security incident not found")
    if incident.case_id:
        return MessageResponse(message=f"Incident is already linked to case {incident.case_id}")

    if payload and payload.case_id:
        case = db.get(InvestigationCase, payload.case_id)
        if not case:
            raise api_error(404, "CASE_NOT_FOUND", "Investigation case not found")
    else:
        prefix = utc_now().strftime("DBB-%Y%m%d")
        count = db.scalar(select(func.count(InvestigationCase.id)).where(InvestigationCase.case_number.like(f"{prefix}-%"))) or 0
        case = InvestigationCase(
            case_uuid=str(uuid.uuid4()), case_number=f"{prefix}-{count + 1:04d}", title=incident.title,
            description=f"Created from {incident.incident_number}. {incident.summary or ''}".strip(), priority=incident.severity,
            status="OPEN", created_by=actor.id,
        )
        db.add(case)
        db.flush()

    links = db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)).all()
    for link in links:
        existing = db.scalar(select(CaseEvent).where(CaseEvent.case_id == case.id, CaseEvent.event_id == link.event_id))
        if existing:
            continue
        case_link = CaseEvent(case_id=case.id, event_id=link.event_id, added_by=actor.id, relevance="HIGH" if link.contribution_score >= 30 else "MEDIUM", notes=f"Linked automatically from {incident.incident_number}: {link.reason or ''}"[:1000])
        db.add(case_link)
        event = db.get(SecurityEvent, link.event_id)
        add_custody_record(db, action_type="ADDED_TO_CASE", performed_by=actor.id, case_id=case.id, event_id=link.event_id, reason=f"Linked from incident {incident.incident_number}", details={"incident_id": incident.id}, evidence_hash=event.integrity.event_hash if event and event.integrity else None)
    incident.case_id = case.id
    incident.status = "INVESTIGATING"
    add_audit_log(db, action="INCIDENT_LINKED_TO_CASE", user_id=actor.id, resource_type="security_incident", resource_id=str(incident.id), request=request, details={"case_id": case.id, "incident_number": incident.incident_number})
    db.commit()
    return MessageResponse(message=f"Incident linked to investigation {case.case_number}")


@router.get("/assets", response_model=list[SensitiveAssetOut])
def list_assets(db: Session = Depends(get_db), _: User = Depends(require_permission("detections.view"))):
    rows = db.scalars(select(SensitiveAsset).order_by(SensitiveAsset.is_active.desc(), SensitiveAsset.risk_score.desc(), SensitiveAsset.name)).all()
    return [SensitiveAssetOut(id=row.id, name=row.name, match_type=row.match_type, pattern=row.pattern, risk_score=row.risk_score, severity=row.severity, description=row.description, is_active=row.is_active, created_at=row.created_at) for row in rows]


@router.post("/assets", response_model=SensitiveAssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(payload: SensitiveAssetCreate, request: Request, db: Session = Depends(get_db), actor: User = Depends(require_permission("detections.manage"))):
    row = SensitiveAsset(name=payload.name.strip(), match_type=payload.match_type, pattern=payload.pattern.strip(), risk_score=payload.risk_score, severity=payload.severity, description=payload.description.strip() if payload.description else None, created_by=actor.id, is_active=True)
    db.add(row); db.flush()
    add_audit_log(db, action="SENSITIVE_ASSET_CREATED", user_id=actor.id, resource_type="sensitive_asset", resource_id=str(row.id), request=request, details={"name": row.name, "pattern": row.pattern})
    db.commit(); db.refresh(row)
    return SensitiveAssetOut(id=row.id, name=row.name, match_type=row.match_type, pattern=row.pattern, risk_score=row.risk_score, severity=row.severity, description=row.description, is_active=row.is_active, created_at=row.created_at)


@router.patch("/assets/{asset_id}", response_model=SensitiveAssetOut)
def update_asset(
    asset_id: int,
    payload: SensitiveAssetUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("detections.manage")),
):
    row = db.get(SensitiveAsset, asset_id)
    if not row:
        raise api_error(404, "ASSET_NOT_FOUND", "Sensitive asset not found")
    changes = payload.model_dump(exclude_unset=True)
    before = {key: getattr(row, key) for key in changes}
    for key, value in changes.items():
        if key in {"name", "pattern"} and isinstance(value, str):
            value = value.strip()
        if key == "description" and isinstance(value, str):
            value = value.strip() or None
        setattr(row, key, value)
    add_audit_log(
        db,
        action="SENSITIVE_ASSET_UPDATED",
        user_id=actor.id,
        resource_type="sensitive_asset",
        resource_id=str(row.id),
        request=request,
        details={"name": row.name, "before": before, "after": changes},
    )
    db.commit(); db.refresh(row)
    return SensitiveAssetOut(
        id=row.id, name=row.name, match_type=row.match_type, pattern=row.pattern,
        risk_score=row.risk_score, severity=row.severity, description=row.description,
        is_active=row.is_active, created_at=row.created_at,
    )


@router.delete("/assets/{asset_id}", response_model=MessageResponse)
def disable_asset(asset_id: int, request: Request, db: Session = Depends(get_db), actor: User = Depends(require_permission("detections.manage"))):
    row = db.get(SensitiveAsset, asset_id)
    if not row:
        raise api_error(404, "ASSET_NOT_FOUND", "Sensitive asset not found")
    row.is_active = False
    add_audit_log(db, action="SENSITIVE_ASSET_DISABLED", user_id=actor.id, resource_type="sensitive_asset", resource_id=str(row.id), request=request, details={"name": row.name})
    db.commit()
    return MessageResponse(message="Sensitive asset disabled")


@router.get("/rules", response_model=list[DetectionRuleOut])
def list_rules(db: Session = Depends(get_db), _: User = Depends(require_permission("detections.view"))):
    ensure_default_rules(db); db.commit()
    rows = db.scalars(select(DetectionRule).order_by(DetectionRule.rule_type, DetectionRule.code)).all()
    return [DetectionRuleOut(id=r.id, code=r.code, name=r.name, description=r.description, rule_type=r.rule_type, severity=r.severity, risk_score=r.risk_score, is_enabled=r.is_enabled, config=r.config) for r in rows]


@router.patch("/rules/{rule_id}", response_model=DetectionRuleOut)
def update_rule(rule_id: int, payload: DetectionRuleUpdate, request: Request, db: Session = Depends(get_db), actor: User = Depends(require_permission("detections.manage"))):
    row = db.get(DetectionRule, rule_id)
    if not row:
        raise api_error(404, "RULE_NOT_FOUND", "Detection rule not found")
    changes = payload.model_dump(exclude_unset=True)
    for key, value in changes.items():
        setattr(row, key, value)
    add_audit_log(db, action="DETECTION_RULE_UPDATED", user_id=actor.id, resource_type="detection_rule", resource_id=str(row.id), request=request, details={"code": row.code, "changes": changes})
    db.commit(); db.refresh(row)
    return DetectionRuleOut(id=row.id, code=row.code, name=row.name, description=row.description, rule_type=row.rule_type, severity=row.severity, risk_score=row.risk_score, is_enabled=row.is_enabled, config=row.config)


@router.get("/baselines", response_model=list[BaselineOut])
def list_baselines(db: Session = Depends(get_db), _: User = Depends(require_permission("detections.view"))):
    rows = db.scalars(select(BehaviorBaseline).order_by(BehaviorBaseline.sample_count.desc(), BehaviorBaseline.subject_key)).all()
    return [BaselineOut(id=r.id, subject_type=r.subject_type, subject_key=r.subject_key, sample_count=r.sample_count, known_hosts=r.known_hosts or [], known_networks=r.known_networks or [], usual_start_hour=r.usual_start_hour, usual_end_hour=r.usual_end_hour, calculated_at=r.calculated_at) for r in rows]


@router.post("/baselines/rebuild", response_model=MessageResponse)
def rebuild_baselines(request: Request, db: Session = Depends(get_db), actor: User = Depends(require_permission("detections.manage"))):
    count = rebuild_all_baselines(db); db.commit()
    add_audit_log(db, action="BEHAVIOR_BASELINES_REBUILT", user_id=actor.id, resource_type="behavior_baseline", resource_id="all", request=request, details={"count": count})
    db.commit()
    return MessageResponse(message=f"Rebuilt {count} user behavior baselines")
