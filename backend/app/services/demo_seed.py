from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.audit import AuditLog
from app.models.cases import CaseEvent, CaseNote, InvestigationCase
from app.models.detection import BehaviorBaseline, IncidentEvent, IncidentRuleHit, SecurityIncident, SensitiveAsset
from app.models.rbac import User
from app.models.telemetry import (
    Collector,
    CollectorHeartbeat,
    CollectorSource,
    EventIntegrity,
    IntegrityStream,
    LogSource,
    SecurityEvent,
)
from app.services.audit import add_audit_log
from app.services.collector_security import hash_collector_api_key
from app.services.custody import add_custody_record
from app.services.detection import process_event_for_detection, rebuild_user_baseline
from app.services.integrity import calculate_chain_hash, calculate_event_hash

DEMO_SEED_VERSION = "2026.09-demo-v1"
DEMO_NAMESPACE = uuid.UUID("f3f2a1b8-77b8-4e14-9d25-0f8f6f7b6a10")


def _stable_uuid(name: str) -> str:
    return str(uuid.uuid5(DEMO_NAMESPACE, name))


def _now() -> datetime:
    return datetime.utcnow().replace(microsecond=0)


def _ensure_collector(
    db: Session,
    *,
    name: str,
    collector_type: str,
    hostname: str | None,
    ip_address: str | None,
    version: str,
    description: str,
    status: str,
    metadata: dict,
) -> Collector:
    row = db.scalar(select(Collector).where(Collector.name == name))
    if row is None:
        row = Collector(
            collector_uuid=_stable_uuid(f"collector:{name}"),
            name=name,
            collector_type=collector_type,
            hostname=hostname,
            ip_address=ip_address,
            version=version,
            description=description,
            status=status,
            authentication_identity=hash_collector_api_key(f"dbb-demo-{name.lower()}-key"),
            metadata_json={**metadata, "demo_seed_version": DEMO_SEED_VERSION},
            last_seen_at=_now(),
        )
        db.add(row)
        db.flush()
    else:
        meta = dict(row.metadata_json or {})
        if meta.get("demo_seed_version") == DEMO_SEED_VERSION:
            # Keep presentation collectors visibly healthy after each launcher run.
            row.last_seen_at = _now()
            row.status = status
            row.hostname = row.hostname or hostname
            row.ip_address = row.ip_address or ip_address
            row.version = row.version or version
    return row


def _ensure_source(
    db: Session,
    *,
    name: str,
    source_type: str,
    hostname: str | None,
    ip_address: str | None,
    operating_system: str | None,
    environment: str,
    description: str,
    metadata: dict,
) -> LogSource:
    row = db.scalar(select(LogSource).where(LogSource.name == name))
    if row is None:
        row = LogSource(
            source_uuid=_stable_uuid(f"source:{name}"),
            name=name,
            source_type=source_type,
            hostname=hostname,
            ip_address=ip_address,
            operating_system=operating_system,
            environment=environment,
            description=description,
            is_active=True,
            metadata_json={**metadata, "demo_seed_version": DEMO_SEED_VERSION},
        )
        db.add(row)
        db.flush()
    return row


def _ensure_link_and_stream(db: Session, collector: Collector, source: LogSource) -> IntegrityStream:
    link = db.scalar(
        select(CollectorSource).where(
            CollectorSource.collector_id == collector.id,
            CollectorSource.source_id == source.id,
        )
    )
    if link is None:
        db.add(CollectorSource(
            collector_id=collector.id,
            source_id=source.id,
            is_primary=True,
            enabled=True,
            config={"demo_seed_version": DEMO_SEED_VERSION},
        ))
        db.flush()

    stream = db.scalar(select(IntegrityStream).where(IntegrityStream.source_id == source.id).order_by(IntegrityStream.id).limit(1))
    if stream is None:
        stream = IntegrityStream(
            stream_uuid=_stable_uuid(f"stream:{source.name}"),
            source_id=source.id,
            name=f"{source.name} Evidence Stream"[:150],
            stream_key=f"source:{source.source_uuid}",
            hash_algorithm="SHA-256",
            current_sequence=0,
            last_chain_hash=None,
            status="ACTIVE",
        )
        db.add(stream)
        db.flush()
    return stream


def _ensure_heartbeat(db: Session, collector: Collector, *, epm: int, queue: int) -> None:
    exists = db.scalar(
        select(CollectorHeartbeat.id)
        .where(CollectorHeartbeat.collector_id == collector.id)
        .order_by(CollectorHeartbeat.id.desc())
        .limit(1)
    )
    if exists is None:
        db.add(CollectorHeartbeat(
            collector_id=collector.id,
            heartbeat_time=_now(),
            status="ONLINE",
            events_per_minute=epm,
            queue_size=queue,
            cpu_usage=18.5,
            memory_usage=42.0,
            disk_usage=36.0,
            details={"demo_seed_version": DEMO_SEED_VERSION, "mode": "presentation"},
        ))


def _ensure_event(
    db: Session,
    *,
    key: str,
    collector: Collector,
    source: LogSource,
    stream: IntegrityStream,
    timestamp: datetime,
    event_type: str,
    category: str,
    severity: str,
    severity_score: int,
    action: str,
    username: str | None = None,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    destination_port: int | None = None,
    process_name: str | None = None,
    session_id: str | None = None,
    parser_name: str = "demo-seed",
    parser_version: str = "1.0",
    normalized_data: dict | None = None,
    verification_status: str = "UNVERIFIED",
) -> SecurityEvent:
    event_uuid = _stable_uuid(f"event:{key}")
    existing = db.scalar(select(SecurityEvent).where(SecurityEvent.event_uuid == event_uuid))
    if existing is not None:
        return existing

    received = timestamp + timedelta(seconds=2)
    data = dict(normalized_data or {})
    data.update({
        "demo_seed": True,
        "demo_seed_version": DEMO_SEED_VERSION,
        "normalized_event_type": event_type,
    })
    raw_payload = {
        "demo": True,
        "event_type": event_type,
        "source": source.name,
        "timestamp": timestamp.isoformat(timespec="seconds"),
        "data": data,
    }
    event = SecurityEvent(
        event_uuid=event_uuid,
        source_id=source.id,
        collector_id=collector.id,
        stream_id=stream.id,
        event_type=event_type,
        category=category,
        severity=severity,
        severity_score=severity_score,
        hostname=source.hostname or collector.hostname,
        username=username,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        action=action,
        process_name=process_name,
        process_id=None,
        session_id=session_id,
        original_timestamp=timestamp,
        received_timestamp=received,
        raw_event=json.dumps(raw_payload, ensure_ascii=False, sort_keys=True),
        normalized_data=data,
        parser_name=parser_name,
        parser_version=parser_version,
        ingestion_status="STORED",
    )

    sequence = int(stream.current_sequence or 0) + 1
    protected = {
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
    event_hash = calculate_event_hash(protected)
    previous_hash = stream.last_chain_hash
    chain_hash = calculate_chain_hash(sequence, event_hash, previous_hash)

    db.add(event)
    db.flush()
    db.add(EventIntegrity(
        event_id=event.id,
        stream_id=stream.id,
        sequence_number=sequence,
        hash_algorithm="SHA-256",
        event_hash=event_hash,
        previous_hash=previous_hash,
        chain_hash=chain_hash,
        verification_status=verification_status,
        last_verified_at=_now() if verification_status == "VALID" else None,
    ))
    stream.current_sequence = sequence
    stream.last_chain_hash = chain_hash
    source.last_event_at = received
    collector.last_seen_at = _now()
    db.flush()
    return event


def ensure_demo_data(db: Session, admin: User) -> dict[str, int | str]:
    """Create a small, internally consistent presentation dataset.

    Fresh databases receive a complete demo scenario. Existing installations that
    already contain real operational data are never polluted with sample evidence.
    Once the demo scenario exists, later launcher runs repair its missing companion
    objects idempotently without deleting or replacing user evidence.
    """
    now = _now()

    demo_collector_uuid = _stable_uuid("collector:FINANCE-PC-01")
    demo_marker_exists = db.scalar(
        select(Collector.id).where(Collector.collector_uuid == demo_collector_uuid)
    ) is not None
    operational_rows = sum(int(db.scalar(select(func.count(model.id))) or 0) for model in (Collector, LogSource, SecurityEvent, InvestigationCase))
    if operational_rows > 0 and not demo_marker_exists:
        return {
            "collectors": 0,
            "sources": 0,
            "events_seeded": 0,
            "case": "skipped-existing-installation",
            "demo_seed_version": DEMO_SEED_VERSION,
            "mode": "skipped_existing_data",
        }

    # Devices / connectors shown in Log Collection.
    win_collector = _ensure_collector(
        db, name="FINANCE-PC-01", collector_type="WINDOWS", hostname="FINANCE-PC-01",
        ip_address="192.168.10.21", version="1.4.5", description="Demo finance Windows endpoint",
        status="ONLINE", metadata={"managed_device": True, "environment": "Finance"},
    )
    linux_collector = _ensure_collector(
        db, name="SOC-SERVER-01", collector_type="LINUX", hostname="SOC-SERVER-01",
        ip_address="192.168.10.30", version="1.0.0", description="Demo SOC Linux endpoint",
        status="ONLINE", metadata={"managed_device": True, "environment": "SOC"},
    )
    syslog_collector = _ensure_collector(
        db, name="HQ-SYSLOG", collector_type="SYSLOG", hostname="DBB-SYSLOG-01",
        ip_address="192.168.10.10", version="1.0.0", description="Headquarters Syslog connector",
        status="ONLINE", metadata={"managed_device": False, "environment": "Production"},
    )
    api_collector = _ensure_collector(
        db, name="ERP-API", collector_type="API", hostname="DBB-API-01",
        ip_address="192.168.10.11", version="1.0.0", description="ERP application API connector",
        status="ONLINE", metadata={"managed_device": False, "environment": "Production"},
    )

    win_source = _ensure_source(
        db, name="FINANCE-PC-01", source_type="WINDOWS", hostname="FINANCE-PC-01",
        ip_address="192.168.10.21", operating_system="Windows 11 Pro", environment="Finance",
        description="Windows endpoint source for the finance team", metadata={"managed_device": True},
    )
    linux_source = _ensure_source(
        db, name="SOC-SERVER-01", source_type="LINUX", hostname="SOC-SERVER-01",
        ip_address="192.168.10.30", operating_system="Ubuntu 24.04 LTS", environment="SOC",
        description="Linux monitoring server source", metadata={"managed_device": True},
    )
    fw_source = _ensure_source(
        db, name="FORTIGATE-HQ", source_type="FIREWALL", hostname="FG-HQ-01",
        ip_address="192.168.10.1", operating_system="FortiOS", environment="Production",
        description="Headquarters perimeter firewall", metadata={"vendor": "Fortinet"},
    )
    erp_source = _ensure_source(
        db, name="ERP-PRODUCTION", source_type="APPLICATION", hostname="ERP-APP-01",
        ip_address="192.168.10.40", operating_system="Linux", environment="Production",
        description="Production ERP application", metadata={"application": "ERP"},
    )

    win_stream = _ensure_link_and_stream(db, win_collector, win_source)
    linux_stream = _ensure_link_and_stream(db, linux_collector, linux_source)
    fw_stream = _ensure_link_and_stream(db, syslog_collector, fw_source)
    erp_stream = _ensure_link_and_stream(db, api_collector, erp_source)

    _ensure_heartbeat(db, win_collector, epm=8, queue=0)
    _ensure_heartbeat(db, linux_collector, epm=3, queue=0)
    _ensure_heartbeat(db, syslog_collector, epm=12, queue=0)
    _ensure_heartbeat(db, api_collector, epm=4, queue=0)

    asset = db.scalar(select(SensitiveAsset).where(SensitiveAsset.name == "Finance Sensitive Documents"))
    if asset is None:
        asset = SensitiveAsset(
            name="Finance Sensitive Documents",
            match_type="PATH_PREFIX",
            pattern=r"C:\Users\Remas\Documents\Finance",
            risk_score=40,
            severity="HIGH",
            is_active=True,
            description="Demo sensitive finance folder used for incident-correlation testing.",
            created_by=admin.id,
        )
        db.add(asset)
        db.flush()

    db.commit()

    # Only seed raw demo events into an empty evidence store. This guarantees we
    # never mix sample evidence into a live installation that already collected data.
    total_events = int(db.scalar(select(func.count(SecurityEvent.id))) or 0)
    demo_event_uuid = _stable_uuid("event:finance-failed-1")
    demo_exists = db.scalar(select(SecurityEvent.id).where(SecurityEvent.event_uuid == demo_event_uuid)) is not None
    events_seeded = 0

    events: dict[str, SecurityEvent] = {}
    if total_events == 0 or demo_exists:
        start = now - timedelta(minutes=55)
        specs = [
            ("finance-failed-1", 0, "USER_LOGON_FAILED", "AUTHENTICATION", "MEDIUM", 45, "DENY", {"event_id": 4625, "username": r"CORP\remas", "domain": "CORP", "logon_type": "2", "workstation": "FINANCE-PC-01"}),
            ("finance-failed-2", 1, "USER_LOGON_FAILED", "AUTHENTICATION", "MEDIUM", 45, "DENY", {"event_id": 4625, "username": r"CORP\remas", "domain": "CORP", "logon_type": "2", "workstation": "FINANCE-PC-01"}),
            ("finance-failed-3", 2, "USER_LOGON_FAILED", "AUTHENTICATION", "MEDIUM", 45, "DENY", {"event_id": 4625, "username": r"CORP\remas", "domain": "CORP", "logon_type": "2", "workstation": "FINANCE-PC-01"}),
            ("finance-logon", 4, "USER_LOGON", "AUTHENTICATION", "LOW", 25, "ALLOW", {"event_id": 4624, "username": r"CORP\remas", "domain": "CORP", "logon_type": "2", "workstation": "FINANCE-PC-01", "session_id": "0x3A71"}),
            ("finance-open", 6, "FILE_OPENED", "FILE_SYSTEM", "LOW", 20, "OPEN", {"event_id": 4663, "file_name": "quarterly_report.xlsx", "path": r"C:\Users\Remas\Documents\Finance\quarterly_report.xlsx", "object_kind": "FILE", "actor_proven": True, "forensic_strength": "PRIMARY", "sensor": "Windows Security Object Access"}),
            ("finance-modified", 8, "FILE_MODIFIED", "FILE_SYSTEM", "LOW", 25, "MODIFY", {"event_id": "FSWATCH", "file_name": "quarterly_report.xlsx", "path": r"C:\Users\Remas\Documents\Finance\quarterly_report.xlsx", "object_kind": "FILE", "actor_proven": False, "forensic_strength": "SUPPLEMENTAL", "sensor": "FileSystemWatcher"}),
            ("finance-renamed", 10, "FILE_RENAMED", "FILE_SYSTEM", "LOW", 25, "RENAME", {"event_id": "FSWATCH", "old_name": "quarterly_report.xlsx", "old_path": r"C:\Users\Remas\Documents\Finance\quarterly_report.xlsx", "new_name": "quarterly_report_final.xlsx", "new_path": r"C:\Users\Remas\Documents\Finance\quarterly_report_final.xlsx", "path": r"C:\Users\Remas\Documents\Finance\quarterly_report_final.xlsx", "display_change": "quarterly_report.xlsx → quarterly_report_final.xlsx", "object_kind": "FILE", "actor_proven": False, "forensic_strength": "SUPPLEMENTAL"}),
            ("finance-network", 12, "NETWORK_CHANGED", "NETWORK", "LOW", 20, "MODIFY", {"event_id": "NETWORK_STATE", "adapter_name": "Intel Wi-Fi 6", "ssid": "HQ-CORP", "ipv4": "192.168.10.21", "old_ipv4": "192.168.10.20", "new_ipv4": "192.168.10.21", "gateway": "192.168.10.1"}),
            ("finance-logoff", 16, "USER_LOGOFF", "AUTHENTICATION", "INFO", 10, "LOGOFF", {"event_id": 4634, "username": r"CORP\remas", "domain": "CORP", "session_id": "0x3A71"}),
        ]
        for key, minute, etype, category, severity, severity_score, action, data in specs:
            before = db.scalar(select(SecurityEvent.id).where(SecurityEvent.event_uuid == _stable_uuid(f"event:{key}")))
            parser = "windows-filesystem-watcher" if etype.startswith("FILE_") and etype != "FILE_OPENED" else "windows-authentication"
            if etype == "FILE_OPENED":
                parser = "windows-security-object-access"
            elif etype.startswith("NETWORK_") or etype == "IP_CHANGED":
                parser = "windows-network-state"
            event = _ensure_event(
                db,
                key=key,
                collector=win_collector,
                source=win_source,
                stream=win_stream,
                timestamp=start + timedelta(minutes=minute),
                event_type=etype,
                category=category,
                severity=severity,
                severity_score=severity_score,
                action=action,
                username=r"CORP\remas" if category in {"AUTHENTICATION", "FILE_SYSTEM"} else None,
                source_ip="192.168.10.21",
                process_name="WINWORD.EXE" if etype.startswith("FILE_") else None,
                session_id="0x3A71" if category in {"AUTHENTICATION", "FILE_SYSTEM"} else None,
                parser_name=parser,
                parser_version="1.4.5",
                normalized_data=data,
                verification_status="VALID" if key in {"finance-logon", "finance-open"} else "UNVERIFIED",
            )
            events[key] = event
            if before is None:
                events_seeded += 1

        # Additional sources make the collection/dashboard pages useful immediately.
        events["linux-logon"] = _ensure_event(
            db, key="linux-logon", collector=linux_collector, source=linux_source, stream=linux_stream,
            timestamp=now - timedelta(minutes=28), event_type="USER_LOGON", category="AUTHENTICATION",
            severity="LOW", severity_score=20, action="ALLOW", username="socanalyst",
            source_ip="192.168.10.30", parser_name="linux-auth", normalized_data={"event_id": "sshd", "username": "socanalyst", "service": "sshd"},
        )
        events["firewall-block"] = _ensure_event(
            db, key="firewall-block", collector=syslog_collector, source=fw_source, stream=fw_stream,
            timestamp=now - timedelta(minutes=22), event_type="NETWORK_CONNECTION_BLOCKED", category="NETWORK",
            severity="MEDIUM", severity_score=55, action="DENY", source_ip="203.0.113.44",
            destination_ip="192.168.10.21", destination_port=445, parser_name="syslog-fortigate",
            normalized_data={"event_id": "FGT-UTM", "policy": "WAN-BLOCK", "protocol": "TCP", "message": "Inbound SMB connection blocked"},
        )
        events["erp-failed"] = _ensure_event(
            db, key="erp-failed", collector=api_collector, source=erp_source, stream=erp_stream,
            timestamp=now - timedelta(minutes=18), event_type="USER_LOGON_FAILED", category="AUTHENTICATION",
            severity="MEDIUM", severity_score=45, action="DENY", username="finance.api",
            source_ip="198.51.100.23", destination_ip="192.168.10.40", destination_port=443,
            parser_name="erp-api", normalized_data={"event_id": "ERP-AUTH-401", "username": "finance.api", "application": "ERP", "reason": "Invalid credentials"},
        )
        db.commit()

        # Build a real incident through the same correlation engine used for live events.
        for key in ["finance-failed-1", "finance-failed-2", "finance-failed-3", "finance-logon", "finance-open", "finance-modified", "finance-renamed", "finance-network"]:
            if key in events:
                process_event_for_detection(db, events[key].id)

        rebuild_user_baseline(db, r"CORP\remas")
        db.commit()

    # Repair/create one presentation investigation and connect it to the detected incident.
    incident = db.scalar(
        select(SecurityIncident)
        .where(SecurityIncident.hostname == "FINANCE-PC-01")
        .order_by(SecurityIncident.id.asc())
        .limit(1)
    )
    case = db.scalar(select(InvestigationCase).where(InvestigationCase.case_number == "DBB-DEMO-0001"))
    if case is None:
        case = InvestigationCase(
            case_uuid=_stable_uuid("case:demo-finance"),
            case_number="DBB-DEMO-0001",
            title="اشتباه وصول إلى ملفات مالية حساسة",
            description="قضية افتراضية مترابطة لعرض دورة التحقيق: مصادقة، وصول إلى ملف حساس، تعديل، وربط الأدلة.",
            status="IN_PROGRESS",
            priority="HIGH",
            created_by=admin.id,
            assigned_to=admin.id,
            opened_at=now - timedelta(minutes=35),
        )
        db.add(case)
        db.flush()
        add_audit_log(
            db,
            action="DEMO_CASE_CREATED",
            user_id=admin.id,
            resource_type="investigation_case",
            resource_id=str(case.id),
            details={"demo_seed_version": DEMO_SEED_VERSION},
        )

    if incident is not None:
        incident.case_id = case.id
        incident.status = "INVESTIGATING"

    demo_case_events = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.source_id == win_source.id)
        .order_by(SecurityEvent.original_timestamp.asc(), SecurityEvent.id.asc())
        .limit(8)
    ).all()
    for event in demo_case_events:
        link = db.scalar(select(CaseEvent).where(CaseEvent.case_id == case.id, CaseEvent.event_id == event.id))
        if link is None:
            relevance = "HIGH" if event.event_type in {"USER_LOGON", "FILE_OPENED", "FILE_MODIFIED", "FILE_RENAMED"} else "MEDIUM"
            db.add(CaseEvent(
                case_id=case.id,
                event_id=event.id,
                added_by=admin.id,
                relevance=relevance,
                notes="Demo evidence linked during initial platform bootstrap.",
                added_at=now - timedelta(minutes=20),
            ))
            db.flush()
            integrity = db.scalar(select(EventIntegrity).where(EventIntegrity.event_id == event.id))
            add_custody_record(
                db,
                action_type="ADDED_TO_CASE",
                performed_by=admin.id,
                case_id=case.id,
                event_id=event.id,
                reason="Initial demo investigation evidence",
                details={"demo_seed_version": DEMO_SEED_VERSION, "relevance": relevance},
                evidence_hash=integrity.event_hash if integrity else None,
            )

    note_specs = [
        ("GENERAL", "تم فتح القضية لمراجعة سلسلة نشاط تجريبية على جهاز القسم المالي.", True),
        ("FINDING", "أظهر التسلسل تسجيل دخول بعد محاولات فاشلة ثم نشاطًا على ملف مصنف كأصل حساس.", False),
        ("CONCLUSION", "هذه بيانات عرض افتراضية صالحة لاختبار Timeline وسلامة الأدلة وسلسلة الحيازة.", False),
    ]
    for note_type, content, pinned in note_specs:
        exists = db.scalar(select(CaseNote.id).where(CaseNote.case_id == case.id, CaseNote.note_type == note_type, CaseNote.content == content))
        if exists is None:
            db.add(CaseNote(case_id=case.id, user_id=admin.id, note_type=note_type, content=content, is_pinned=pinned))

    db.commit()

    # A baseline row should exist even if the demo event block was skipped on an
    # existing installation. Do not overwrite a real learned baseline.
    baseline = db.scalar(select(BehaviorBaseline).where(BehaviorBaseline.subject_type == "USER", BehaviorBaseline.subject_key == r"CORP\remas"))
    if baseline is None:
        db.add(BehaviorBaseline(
            subject_type="USER",
            subject_key=r"CORP\remas",
            sample_count=6,
            known_hosts=["FINANCE-PC-01"],
            known_networks=["HQ-CORP"],
            usual_start_hour=8,
            usual_end_hour=17,
            metadata_json={"demo_seed_version": DEMO_SEED_VERSION, "source": "bootstrap_demo"},
        ))
        db.commit()

    return {
        "collectors": 4,
        "sources": 4,
        "events_seeded": events_seeded,
        "case": "DBB-DEMO-0001",
        "demo_seed_version": DEMO_SEED_VERSION,
        "mode": "ready",
    }
