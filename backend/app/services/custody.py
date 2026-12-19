from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.cases import ChainOfCustody


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def add_custody_record(
    db: Session,
    *,
    action_type: str,
    performed_by: int,
    case_id: int | None = None,
    event_id: int | None = None,
    export_id: int | None = None,
    reason: str | None = None,
    details: dict[str, Any] | None = None,
    evidence_hash: str | None = None,
) -> ChainOfCustody:
    previous = db.scalar(
        select(ChainOfCustody)
        .order_by(ChainOfCustody.id.desc())
        .limit(1)
        .with_for_update()
    )
    timestamp = _utc_now()
    previous_hash = previous.record_hash if previous else None
    payload = {
        "case_id": case_id,
        "event_id": event_id,
        "export_id": export_id,
        "action_type": action_type,
        "performed_by": performed_by,
        "action_timestamp": timestamp.isoformat(timespec="microseconds"),
        "reason": reason,
        "details": details or {},
        "evidence_hash": evidence_hash,
        "previous_record_hash": previous_hash or "",
    }
    record_hash = hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    row = ChainOfCustody(
        case_id=case_id,
        event_id=event_id,
        export_id=export_id,
        action_type=action_type,
        performed_by=performed_by,
        action_timestamp=timestamp,
        reason=reason,
        details=details,
        evidence_hash=evidence_hash,
        previous_record_hash=previous_hash,
        record_hash=record_hash,
    )
    db.add(row)
    return row
