from fastapi import APIRouter, Depends, Request
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_current_user, require_permission
from app.core.api_errors import api_error
from app.db.session import get_db
from app.models.rbac import User
from app.models.cases import ChainOfCustody
from app.models.telemetry import CollectorSource, EventIntegrity, IntegrityCheckpoint, IntegrityStream, SecurityEvent
from app.schemas.telemetry import IntegrityStreamOut, IntegrityVerifyResult, VerificationIssue
from app.services.audit import add_audit_log
from app.services.custody import add_custody_record
from app.services.integrity import calculate_chain_hash, calculate_event_hash, checkpoint_hash, classify_history_status, model_event_values, utc_now

router = APIRouter(prefix="/integrity", tags=["Evidence Integrity"])


def _primary_collector_name(db: Session, source_id: int) -> str | None:
    link = db.scalar(
        select(CollectorSource)
        .options(joinedload(CollectorSource.collector))
        .where(
            CollectorSource.source_id == source_id,
            CollectorSource.enabled.is_(True),
            CollectorSource.is_primary.is_(True),
        )
        .order_by(CollectorSource.id)
        .limit(1)
    )
    return link.collector.name if link and link.collector else None


@router.post("/events/{event_id}/verify")
def verify_event(
    event_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("integrity.verify")),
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
    integrity = event.integrity
    if not integrity:
        raise api_error(409, "INTEGRITY_RECORD_MISSING", "This event has no integrity record")

    issues = []
    calculated_event_hash = calculate_event_hash(model_event_values(event))
    if calculated_event_hash != integrity.event_hash:
        issues.append({"code": "EVENT_HASH_MISMATCH", "message": "Stored event content no longer matches its evidence hash"})

    calculated_chain = calculate_chain_hash(integrity.sequence_number, integrity.event_hash, integrity.previous_hash)
    if calculated_chain != integrity.chain_hash:
        issues.append({"code": "CHAIN_HASH_MISMATCH", "message": "Stored chain hash is invalid"})

    previous_available = integrity.sequence_number <= 1
    history_complete = integrity.sequence_number <= 1
    if integrity.sequence_number > 1:
        previous = db.scalar(
            select(EventIntegrity)
            .where(
                EventIntegrity.stream_id == integrity.stream_id,
                EventIntegrity.sequence_number == integrity.sequence_number - 1,
            )
        )
        if previous:
            previous_available = True
            history_complete = True
            if integrity.previous_hash != previous.chain_hash:
                issues.append({"code": "PREVIOUS_HASH_MISMATCH", "message": "Previous hash does not match the prior available event"})
        else:
            # A retained/imported stream may start from a trusted baseline. The
            # event can still be self-consistent even when its predecessor is not
            # retained locally.
            previous_available = False
            history_complete = False

    if integrity.sequence_number == 1 and integrity.previous_hash:
        issues.append({"code": "GENESIS_PREVIOUS_HASH", "message": "The first event unexpectedly references a previous hash"})

    verified_at = utc_now()
    integrity.verification_status = "INVALID" if issues else "VALID"
    integrity.last_verified_at = verified_at
    add_custody_record(
        db,
        action_type="VERIFIED",
        performed_by=actor.id,
        event_id=event.id,
        details={
            "valid": not bool(issues),
            "sequence_number": integrity.sequence_number,
            "history_complete": history_complete,
            "previous_available": previous_available,
            "issues": issues,
        },
        evidence_hash=integrity.event_hash,
    )
    add_audit_log(
        db,
        action="EVENT_INTEGRITY_VERIFIED",
        user_id=actor.id,
        resource_type="security_event",
        resource_id=str(event.id),
        request=request,
        details={
            "sequence_number": integrity.sequence_number,
            "valid": not bool(issues),
            "history_complete": history_complete,
            "issues": issues,
        },
    )
    db.commit()
    return {
        "event_id": event.id,
        "event_uuid": event.event_uuid,
        "sequence_number": integrity.sequence_number,
        "valid": not bool(issues),
        "verification_status": integrity.verification_status,
        "verified_at": verified_at,
        "history_complete": history_complete,
        "previous_available": previous_available,
        "issues": issues,
    }


@router.get("/streams", response_model=list[IntegrityStreamOut])
def list_streams(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    streams = db.scalars(
        select(IntegrityStream)
        .options(joinedload(IntegrityStream.source))
        .order_by(IntegrityStream.name)
    ).unique().all()
    result = []
    for stream in streams:
        stats = db.execute(
            select(
                func.sum(case((EventIntegrity.verification_status == "VALID", 1), else_=0)),
                func.sum(case((EventIntegrity.verification_status == "INVALID", 1), else_=0)),
                func.sum(case((EventIntegrity.verification_status == "UNVERIFIED", 1), else_=0)),
                func.max(EventIntegrity.last_verified_at),
            ).where(EventIntegrity.stream_id == stream.id)
        ).one()
        checkpoint_count = db.scalar(
            select(func.count(IntegrityCheckpoint.id)).where(IntegrityCheckpoint.stream_id == stream.id)
        ) or 0
        first_integrity = db.scalar(
            select(EventIntegrity)
            .where(EventIntegrity.stream_id == stream.id)
            .order_by(EventIntegrity.sequence_number.asc())
            .limit(1)
        )
        first_sequence = first_integrity.sequence_number if first_integrity else None
        history_complete, history_status = classify_history_status(
            has_rows=first_integrity is not None,
            first_sequence=first_sequence,
            first_previous_hash=first_integrity.previous_hash if first_integrity else None,
            broken=stream.status == "BROKEN",
        )

        result.append(IntegrityStreamOut(
            id=stream.id,
            stream_uuid=stream.stream_uuid,
            name=stream.name,
            source_name=stream.source.name,
            source_type=stream.source.source_type,
            collector_name=_primary_collector_name(db, stream.source_id),
            current_sequence=stream.current_sequence,
            hash_algorithm=stream.hash_algorithm,
            last_chain_hash=stream.last_chain_hash,
            last_checkpoint_hash=stream.last_checkpoint_hash,
            status=stream.status,
            valid_records=int(stats[0] or 0),
            invalid_records=int(stats[1] or 0),
            unverified_records=int(stats[2] or 0),
            checkpoint_count=checkpoint_count,
            last_verified_at=stats[3],
            first_sequence=first_sequence,
            history_complete=history_complete,
            history_status=history_status,
        ))
    return result


@router.post("/streams/{stream_id}/verify", response_model=IntegrityVerifyResult)
def verify_stream(
    stream_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_permission("integrity.verify")),
):
    stream = db.scalar(
        select(IntegrityStream).where(IntegrityStream.id == stream_id).with_for_update()
    )
    if not stream:
        raise api_error(404, "STREAM_NOT_FOUND", "Integrity stream not found")

    rows = db.execute(
        select(SecurityEvent, EventIntegrity)
        .join(EventIntegrity, EventIntegrity.event_id == SecurityEvent.id)
        .options(
            joinedload(SecurityEvent.source),
            joinedload(SecurityEvent.collector),
            joinedload(SecurityEvent.stream),
        )
        .where(SecurityEvent.stream_id == stream.id)
        .order_by(EventIntegrity.sequence_number.asc())
    ).all()

    issues: list[VerificationIssue] = []
    first_sequence = rows[0][1].sequence_number if rows else None
    history_complete, _initial_history_status = classify_history_status(
        has_rows=bool(rows),
        first_sequence=first_sequence,
        first_previous_hash=rows[0][1].previous_hash if rows else None,
        broken=False,
    )

    # A retained/imported history can begin at sequence > 1. The first available
    # previous_hash becomes a trusted baseline only for continuity verification of
    # the available segment; it is not treated as proof that the missing prefix
    # exists. Any mismatch after that baseline is still a hard integrity failure.
    previous_chain: str | None = rows[0][1].previous_hash if rows else None
    expected_sequence = first_sequence if first_sequence is not None else 1
    verified_at = utc_now()

    for event, integrity in rows:
        event_issues: list[VerificationIssue] = []
        if integrity.sequence_number != expected_sequence:
            event_issues.append(VerificationIssue(
                sequence_number=integrity.sequence_number,
                event_id=event.id,
                event_uuid=event.event_uuid,
                code="SEQUENCE_GAP",
                message=f"Expected sequence {expected_sequence}, found {integrity.sequence_number}",
            ))
            expected_sequence = integrity.sequence_number

        recalculated_event_hash = calculate_event_hash(model_event_values(event))
        if recalculated_event_hash != integrity.event_hash:
            event_issues.append(VerificationIssue(
                sequence_number=integrity.sequence_number,
                event_id=event.id,
                event_uuid=event.event_uuid,
                code="EVENT_HASH_MISMATCH",
                message="Stored event content no longer matches its evidence hash",
            ))

        if integrity.previous_hash != previous_chain:
            event_issues.append(VerificationIssue(
                sequence_number=integrity.sequence_number,
                event_id=event.id,
                event_uuid=event.event_uuid,
                code="PREVIOUS_HASH_MISMATCH",
                message="Previous chain hash does not match the preceding available record",
            ))

        recalculated_chain = calculate_chain_hash(
            integrity.sequence_number,
            integrity.event_hash,
            integrity.previous_hash,
        )
        if recalculated_chain != integrity.chain_hash:
            event_issues.append(VerificationIssue(
                sequence_number=integrity.sequence_number,
                event_id=event.id,
                event_uuid=event.event_uuid,
                code="CHAIN_HASH_MISMATCH",
                message="Chain hash is invalid",
            ))

        integrity.verification_status = "INVALID" if event_issues else "VALID"
        integrity.last_verified_at = verified_at
        issues.extend(event_issues)
        previous_chain = integrity.chain_hash
        expected_sequence += 1

    # Checkpoints ending before the first retained event belong to unavailable
    # history and must not turn a legitimate PARTIAL history into a false BROKEN
    # result. The first available checkpoint may use its stored predecessor hash as
    # the baseline; continuity is enforced from that point forward.
    chain_by_sequence = {integrity.sequence_number: integrity.chain_hash for _, integrity in rows}
    all_checkpoints = db.scalars(
        select(IntegrityCheckpoint)
        .where(IntegrityCheckpoint.stream_id == stream.id)
        .order_by(IntegrityCheckpoint.end_sequence.asc())
    ).all()
    if first_sequence is not None and not history_complete:
        checkpoints = [cp for cp in all_checkpoints if cp.end_sequence >= first_sequence]
    else:
        checkpoints = list(all_checkpoints)

    previous_checkpoint_hash = (
        checkpoints[0].previous_checkpoint_hash if (checkpoints and not history_complete) else None
    )
    expected_checkpoint_start = (
        checkpoints[0].start_sequence if (checkpoints and not history_complete) else 1
    )
    for checkpoint in checkpoints:
        final_chain = chain_by_sequence.get(checkpoint.end_sequence)
        checkpoint_issues: list[VerificationIssue] = []
        if checkpoint.start_sequence != expected_checkpoint_start:
            checkpoint_issues.append(VerificationIssue(
                sequence_number=checkpoint.end_sequence,
                code="CHECKPOINT_RANGE_GAP",
                message=f"Expected checkpoint start {expected_checkpoint_start}, found {checkpoint.start_sequence}",
            ))
        if not final_chain:
            checkpoint_issues.append(VerificationIssue(
                sequence_number=checkpoint.end_sequence,
                code="CHECKPOINT_TARGET_MISSING",
                message="Checkpoint references an evidence sequence that is missing from the available segment",
            ))
        else:
            expected_checkpoint = checkpoint_hash(
                stream.stream_uuid,
                checkpoint.start_sequence,
                checkpoint.end_sequence,
                final_chain,
                previous_checkpoint_hash,
            )
            if checkpoint.previous_checkpoint_hash != previous_checkpoint_hash:
                checkpoint_issues.append(VerificationIssue(
                    sequence_number=checkpoint.end_sequence,
                    code="CHECKPOINT_LINK_MISMATCH",
                    message="Checkpoint chain does not match the previous available checkpoint",
                ))
            if checkpoint.checkpoint_hash != expected_checkpoint:
                checkpoint_issues.append(VerificationIssue(
                    sequence_number=checkpoint.end_sequence,
                    code="CHECKPOINT_HASH_MISMATCH",
                    message="Checkpoint hash is invalid",
                ))
        checkpoint.verification_status = "INVALID" if checkpoint_issues else "VALID"
        checkpoint.verified_at = verified_at
        issues.extend(checkpoint_issues)
        previous_checkpoint_hash = checkpoint.checkpoint_hash
        expected_checkpoint_start = checkpoint.end_sequence + 1

    # Compare the stream checkpoint head only when the latest stored checkpoint is
    # part of the available checkpoint segment we were able to verify.
    if checkpoints and all_checkpoints and checkpoints[-1].id == all_checkpoints[-1].id:
        if stream.last_checkpoint_hash != checkpoints[-1].checkpoint_hash:
            issues.append(VerificationIssue(
                sequence_number=checkpoints[-1].end_sequence,
                code="CHECKPOINT_HEAD_MISMATCH",
                message="Stream checkpoint head does not match the latest checkpoint",
            ))

    if rows:
        if stream.current_sequence != rows[-1][1].sequence_number:
            issues.append(VerificationIssue(
                sequence_number=stream.current_sequence,
                code="STREAM_SEQUENCE_MISMATCH",
                message="Stream sequence does not match the last available evidence record",
            ))
        if stream.last_chain_hash != rows[-1][1].chain_hash:
            issues.append(VerificationIssue(
                sequence_number=rows[-1][1].sequence_number,
                code="STREAM_HEAD_MISMATCH",
                message="Stream head hash does not match the last available evidence record",
            ))
    elif stream.current_sequence != 0 or stream.last_chain_hash:
        issues.append(VerificationIssue(
            code="EMPTY_STREAM_MISMATCH",
            message="Stream metadata indicates records but no evidence rows exist",
        ))

    stream.status = "BROKEN" if issues else "ACTIVE"
    history_complete, history_status = classify_history_status(
        has_rows=bool(rows),
        first_sequence=first_sequence,
        first_previous_hash=rows[0][1].previous_hash if rows else None,
        broken=bool(issues),
    )

    add_audit_log(
        db,
        action="INTEGRITY_VERIFIED",
        user_id=actor.id,
        resource_type="integrity_stream",
        resource_id=str(stream.id),
        request=request,
        details={
            "checked_records": len(rows),
            "valid": not bool(issues),
            "history_status": history_status,
            "issues": len(issues),
        },
    )
    db.commit()

    return IntegrityVerifyResult(
        stream_id=stream.id,
        stream_uuid=stream.stream_uuid,
        checked_records=len(rows),
        valid=not bool(issues),
        verified_at=verified_at,
        first_sequence=first_sequence,
        last_sequence=rows[-1][1].sequence_number if rows else None,
        history_complete=history_complete,
        history_status=history_status,
        baseline_sequence=first_sequence if (rows and not history_complete) else None,
        issues=issues[:100],
    )
