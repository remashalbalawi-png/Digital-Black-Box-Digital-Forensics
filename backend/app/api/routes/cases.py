import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.api.deps import require_permission
from app.core.api_errors import api_error
from app.db.session import get_db
from app.models.cases import CaseEvent, CaseNote, ChainOfCustody, InvestigationCase
from app.models.rbac import User
from app.models.telemetry import SecurityEvent
from app.schemas.cases import (
    CaseCreate,
    CaseDetail,
    CaseEventAdd,
    CaseEventOut,
    CaseListResponse,
    CaseNoteCreate,
    CaseNoteOut,
    CaseSummary,
    CaseUpdate,
    CaseStats,
    CaseAssigneeOut,
    CustodyOut,
)
from app.schemas.common import MessageResponse
from app.services.audit import add_audit_log
from app.services.custody import add_custody_record
from app.services.normalization import derive_activity_target

router = APIRouter(prefix="/cases", tags=["Investigations"])


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _next_case_number(db: Session) -> str:
    prefix = utc_now().strftime("DBB-%Y%m%d")
    count = db.scalar(select(func.count(InvestigationCase.id)).where(InvestigationCase.case_number.like(f"{prefix}-%"))) or 0
    return f"{prefix}-{count + 1:04d}"


def _summary(db: Session, case: InvestigationCase) -> CaseSummary:
    event_count = db.scalar(select(func.count(CaseEvent.id)).where(CaseEvent.case_id == case.id)) or 0
    note_count = db.scalar(select(func.count(CaseNote.id)).where(CaseNote.case_id == case.id)) or 0
    return CaseSummary(
        id=case.id,
        case_uuid=case.case_uuid,
        case_number=case.case_number,
        title=case.title,
        description=case.description,
        status=case.status,
        priority=case.priority,
        created_by=case.created_by,
        created_by_username=case.creator.username,
        assigned_to=case.assigned_to,
        assigned_to_username=case.assignee.username if case.assignee else None,
        opened_at=case.opened_at,
        closed_at=case.closed_at,
        event_count=int(event_count),
        note_count=int(note_count),
        updated_at=case.updated_at,
    )


def _event_out(link: CaseEvent) -> CaseEventOut:
    event = link.event
    integrity = event.integrity
    target = derive_activity_target(
        event.source.source_type,
        event.event_type,
        event.normalized_data,
        process_name=event.process_name,
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
    )
    return CaseEventOut(
        id=link.id,
        event_id=event.id,
        relevance=link.relevance,
        notes=link.notes,
        added_at=link.added_at,
        added_by_username=link.added_by_user.username,
        event_type=event.event_type,
        category=event.category,
        severity=event.severity,
        hostname=event.hostname,
        username=event.username,
        activity_target=target,
        original_timestamp=event.original_timestamp,
        received_timestamp=event.received_timestamp,
        verification_status=integrity.verification_status if integrity else None,
    )


@router.get("", response_model=CaseListResponse)
def list_cases(
    q: str | None = Query(default=None, max_length=255),
    case_status: str | None = Query(default=None, alias="status", max_length=30),
    priority: str | None = Query(default=None, max_length=20),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=30, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("cases.view")),
):
    filters = []
    if q and q.strip():
        needle = f"%{q.strip()}%"
        filters.append(or_(InvestigationCase.case_number.like(needle), InvestigationCase.title.like(needle), InvestigationCase.description.like(needle)))
    if case_status:
        filters.append(InvestigationCase.status == case_status.strip().upper())
    if priority:
        filters.append(InvestigationCase.priority == priority.strip().upper())

    total = db.scalar(select(func.count(InvestigationCase.id)).where(*filters)) or 0
    rows = db.scalars(
        select(InvestigationCase)
        .options(joinedload(InvestigationCase.creator), joinedload(InvestigationCase.assignee))
        .where(*filters)
        .order_by(InvestigationCase.updated_at.desc(), InvestigationCase.id.desc())
        .offset((page - 1) * limit)
        .limit(limit)
    ).unique().all()
    return CaseListResponse(items=[_summary(db, row) for row in rows], total=total, page=page, limit=limit)


@router.get("/summary", response_model=CaseStats)
def case_summary_stats(
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("cases.view")),
):
    total = db.scalar(select(func.count(InvestigationCase.id))) or 0
    active = db.scalar(
        select(func.count(InvestigationCase.id)).where(
            InvestigationCase.status.notin_(["CLOSED", "ARCHIVED"])
        )
    ) or 0
    critical = db.scalar(
        select(func.count(InvestigationCase.id)).where(InvestigationCase.priority == "CRITICAL")
    ) or 0
    linked_evidence = db.scalar(select(func.count(CaseEvent.id))) or 0
    return CaseStats(
        total=int(total),
        active=int(active),
        critical=int(critical),
        linked_evidence=int(linked_evidence),
    )


@router.get("/assignees", response_model=list[CaseAssigneeOut])
def case_assignees(
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("cases.view")),
):
    users = db.scalars(
        select(User).where(User.is_active.is_(True)).order_by(User.username.asc())
    ).all()
    return [
        CaseAssigneeOut(id=user.id, username=user.username, full_name=user.full_name)
        for user in users
    ]


@router.post("", response_model=CaseSummary, status_code=status.HTTP_201_CREATED)
def create_case(
    payload: CaseCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("cases.create")),
):
    if payload.assigned_to and not db.get(User, payload.assigned_to):
        raise api_error(400, "ASSIGNEE_NOT_FOUND", "Assigned user does not exist", field="assigned_to")

    case = InvestigationCase(
        case_uuid=str(uuid.uuid4()),
        case_number=_next_case_number(db),
        title=payload.title.strip(),
        description=payload.description.strip() if payload.description else None,
        priority=payload.priority,
        status="OPEN",
        created_by=actor.id,
        assigned_to=payload.assigned_to,
    )
    db.add(case)
    try:
        db.flush()
        add_audit_log(db, action="CASE_CREATED", user_id=actor.id, resource_type="investigation_case", resource_id=str(case.id), request=request, details={"case_number": case.case_number, "priority": case.priority})
        db.commit()
    except IntegrityError:
        db.rollback()
        raise api_error(409, "CASE_CONFLICT", "Could not create the case because its generated number conflicts with an existing case")
    case = db.scalar(select(InvestigationCase).options(joinedload(InvestigationCase.creator), joinedload(InvestigationCase.assignee)).where(InvestigationCase.id == case.id))
    return _summary(db, case)


@router.get("/{case_id}", response_model=CaseDetail)
def case_detail(
    case_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_permission("cases.view")),
):
    case = db.scalar(select(InvestigationCase).options(joinedload(InvestigationCase.creator), joinedload(InvestigationCase.assignee)).where(InvestigationCase.id == case_id))
    if not case:
        raise api_error(404, "CASE_NOT_FOUND", "Investigation case not found")

    links = db.scalars(
        select(CaseEvent)
        .options(
            joinedload(CaseEvent.event).joinedload(SecurityEvent.source),
            joinedload(CaseEvent.event).joinedload(SecurityEvent.integrity),
            joinedload(CaseEvent.added_by_user),
        )
        .where(CaseEvent.case_id == case.id)
        .order_by(CaseEvent.added_at.desc())
    ).unique().all()
    notes = db.scalars(select(CaseNote).options(joinedload(CaseNote.user)).where(CaseNote.case_id == case.id).order_by(CaseNote.is_pinned.desc(), CaseNote.created_at.desc())).unique().all()
    custody_rows = db.execute(
        select(ChainOfCustody, User.username)
        .join(User, User.id == ChainOfCustody.performed_by)
        .where(ChainOfCustody.case_id == case.id)
        .order_by(ChainOfCustody.action_timestamp.desc(), ChainOfCustody.id.desc())
        .limit(100)
    ).all()

    base = _summary(db, case).model_dump()
    return CaseDetail(
        **base,
        events=[_event_out(link) for link in links],
        notes=[CaseNoteOut(id=n.id, note_type=n.note_type, content=n.content, is_pinned=n.is_pinned, created_at=n.created_at, updated_at=n.updated_at, username=n.user.username) for n in notes],
        custody=[CustodyOut(id=row.id, action_type=row.action_type, performed_by=row.performed_by, performed_by_username=username, action_timestamp=row.action_timestamp, reason=row.reason, event_id=row.event_id, evidence_hash=row.evidence_hash, record_hash=row.record_hash) for row, username in custody_rows],
    )


@router.patch("/{case_id}", response_model=CaseSummary)
def update_case(
    case_id: int,
    payload: CaseUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("cases.update")),
):
    case = db.scalar(select(InvestigationCase).options(joinedload(InvestigationCase.creator), joinedload(InvestigationCase.assignee)).where(InvestigationCase.id == case_id))
    if not case:
        raise api_error(404, "CASE_NOT_FOUND", "Investigation case not found")
    changes = payload.model_dump(exclude_unset=True)
    if "assigned_to" in changes and changes["assigned_to"] is not None and not db.get(User, changes["assigned_to"]):
        raise api_error(400, "ASSIGNEE_NOT_FOUND", "Assigned user does not exist", field="assigned_to")
    before = {k: getattr(case, k) for k in changes}
    for key, value in changes.items():
        setattr(case, key, value.strip() if isinstance(value, str) and key in {"title", "description"} else value)
    if "status" in changes:
        case.closed_at = utc_now() if changes["status"] in {"CLOSED", "ARCHIVED"} else None
    add_audit_log(db, action="CASE_UPDATED", user_id=actor.id, resource_type="investigation_case", resource_id=str(case.id), request=request, details={"before": before, "after": changes})
    db.commit()
    case = db.scalar(select(InvestigationCase).options(joinedload(InvestigationCase.creator), joinedload(InvestigationCase.assignee)).where(InvestigationCase.id == case.id))
    return _summary(db, case)


@router.post("/{case_id}/events", response_model=CaseEventOut, status_code=status.HTTP_201_CREATED)
def add_event_to_case(
    case_id: int,
    payload: CaseEventAdd,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("cases.update")),
):
    case = db.get(InvestigationCase, case_id)
    if not case:
        raise api_error(404, "CASE_NOT_FOUND", "Investigation case not found")
    event = db.scalar(select(SecurityEvent).options(joinedload(SecurityEvent.source), joinedload(SecurityEvent.integrity)).where(SecurityEvent.id == payload.event_id))
    if not event:
        raise api_error(404, "EVENT_NOT_FOUND", "Security event not found")
    existing = db.scalar(select(CaseEvent).where(CaseEvent.case_id == case_id, CaseEvent.event_id == payload.event_id))
    if existing:
        raise api_error(409, "CASE_EVENT_EXISTS", "This event is already attached to the investigation")

    link = CaseEvent(case_id=case_id, event_id=payload.event_id, added_by=actor.id, relevance=payload.relevance, notes=payload.notes)
    db.add(link)
    db.flush()
    add_custody_record(db, action_type="ADDED_TO_CASE", performed_by=actor.id, case_id=case_id, event_id=event.id, reason=payload.notes, details={"relevance": payload.relevance}, evidence_hash=event.integrity.event_hash if event.integrity else None)
    add_audit_log(db, action="CASE_EVENT_ADDED", user_id=actor.id, resource_type="investigation_case", resource_id=str(case_id), request=request, details={"event_id": event.id, "relevance": payload.relevance})
    db.commit()
    link = db.scalar(select(CaseEvent).options(joinedload(CaseEvent.event).joinedload(SecurityEvent.source), joinedload(CaseEvent.event).joinedload(SecurityEvent.integrity), joinedload(CaseEvent.added_by_user)).where(CaseEvent.id == link.id))
    return _event_out(link)


@router.delete("/{case_id}/events/{event_id}", response_model=MessageResponse)
def remove_event_from_case(
    case_id: int,
    event_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("cases.update")),
):
    link = db.scalar(select(CaseEvent).where(CaseEvent.case_id == case_id, CaseEvent.event_id == event_id))
    if not link:
        raise api_error(404, "CASE_EVENT_NOT_FOUND", "The event is not attached to this case")
    event = db.get(SecurityEvent, event_id)
    db.delete(link)
    add_custody_record(db, action_type="REMOVED_FROM_CASE", performed_by=actor.id, case_id=case_id, event_id=event_id, details={"case_link_removed": True}, evidence_hash=event.integrity.event_hash if event and event.integrity else None)
    add_audit_log(db, action="CASE_EVENT_REMOVED", user_id=actor.id, resource_type="investigation_case", resource_id=str(case_id), request=request, details={"event_id": event_id})
    db.commit()
    return MessageResponse(message="Event removed from the investigation. The original evidence was not deleted.")


@router.post("/{case_id}/notes", response_model=CaseNoteOut, status_code=status.HTTP_201_CREATED)
def add_case_note(
    case_id: int,
    payload: CaseNoteCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("cases.update")),
):
    if not db.get(InvestigationCase, case_id):
        raise api_error(404, "CASE_NOT_FOUND", "Investigation case not found")
    note = CaseNote(case_id=case_id, user_id=actor.id, note_type=payload.note_type, content=payload.content.strip(), is_pinned=payload.is_pinned)
    db.add(note)
    db.flush()
    add_audit_log(db, action="CASE_NOTE_ADDED", user_id=actor.id, resource_type="investigation_case", resource_id=str(case_id), request=request, details={"note_id": note.id, "note_type": note.note_type})
    db.commit()
    db.refresh(note)
    return CaseNoteOut(id=note.id, note_type=note.note_type, content=note.content, is_pinned=note.is_pinned, created_at=note.created_at, updated_at=note.updated_at, username=actor.username)
