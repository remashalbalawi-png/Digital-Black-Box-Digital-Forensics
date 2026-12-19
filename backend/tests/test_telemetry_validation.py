from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.schemas.telemetry import (
    CollectorCreate,
    CollectorEnrollmentRequest,
    EventIngestRequest,
    LogSourceCreate,
    ManagedDeviceCreate,
)
from app.services.integrity import classify_history_status, to_utc_naive


def test_managed_device_requires_explicit_platform_and_optional_environment():
    item = ManagedDeviceCreate(name="  FINANCE-PC-01  ", platform="WINDOWS", environment="   ")
    assert item.name == "FINANCE-PC-01"
    assert item.environment is None

    with pytest.raises(ValidationError):
        ManagedDeviceCreate(name="FINANCE-PC-01")


def test_manual_connector_accepts_only_syslog_api_custom():
    assert CollectorCreate(name="HQ-SYSLOG", collector_type="SYSLOG").collector_type == "SYSLOG"
    assert CollectorCreate(name="ERP-API", collector_type="API").collector_type == "API"
    assert CollectorCreate(name="LEGACY", collector_type="CUSTOM").collector_type == "CUSTOM"

    for invalid in ("WINDOWS", "LINUX", "FIREWALL", "DATABASE", "NETWORK"):
        with pytest.raises(ValidationError):
            CollectorCreate(name="bad-connector", collector_type=invalid)


def test_external_source_rejects_device_source_types():
    item = LogSourceCreate(
        name="HQ-FIREWALL",
        source_type="FIREWALL",
        collector_id=10,
        ip_address="192.168.1.1",
    )
    assert item.ip_address == "192.168.1.1"

    for invalid in ("WINDOWS", "LINUX"):
        with pytest.raises(ValidationError):
            LogSourceCreate(name="device-source", source_type=invalid, collector_id=1)


def test_ip_validation_rejects_invalid_values():
    with pytest.raises(ValidationError):
        LogSourceCreate(
            name="HQ-FIREWALL",
            source_type="FIREWALL",
            collector_id=1,
            ip_address="999.999.1.1",
        )

    with pytest.raises(ValidationError):
        CollectorEnrollmentRequest(enrollment_token="DBB-1234567890123456", ip_address="not-an-ip")


def test_ingest_requires_real_uuids():
    valid = EventIngestRequest(
        source_uuid="11111111-1111-1111-1111-111111111111",
        event_uuid="22222222-2222-2222-2222-222222222222",
        raw_event="raw",
    )
    assert valid.source_uuid == "11111111-1111-1111-1111-111111111111"

    with pytest.raises(ValidationError):
        EventIngestRequest(source_uuid="x" * 36, raw_event="raw")


def test_timezone_aware_timestamp_is_converted_to_utc():
    value = datetime(2026, 9, 11, 15, 0, tzinfo=timezone.utc).astimezone(
        timezone.utc
    )
    assert to_utc_naive(value) == datetime(2026, 9, 11, 15, 0)

    plus_three = datetime(2026, 9, 11, 18, 0, tzinfo=timezone.utc).astimezone(
        timezone.utc
    )
    assert to_utc_naive(plus_three) == datetime(2026, 9, 11, 18, 0)


def test_timezone_offset_is_not_merely_stripped():
    # Build +03:00 explicitly so 15:00+03:00 becomes 12:00 UTC.
    from datetime import timedelta

    value = datetime(2026, 9, 11, 15, 0, tzinfo=timezone(timedelta(hours=3)))
    assert to_utc_naive(value) == datetime(2026, 9, 11, 12, 0)


def test_integrity_history_states():
    assert classify_history_status(
        has_rows=True,
        first_sequence=1,
        first_previous_hash=None,
        broken=False,
    ) == (True, "COMPLETE")

    complete, status = classify_history_status(
        has_rows=True,
        first_sequence=116,
        first_previous_hash="a" * 64,
        broken=False,
    )
    assert complete is False
    assert status == "PARTIAL"

    complete, status = classify_history_status(
        has_rows=True,
        first_sequence=116,
        first_previous_hash="a" * 64,
        broken=True,
    )
    assert complete is False
    assert status == "BROKEN"

    assert classify_history_status(
        has_rows=False,
        first_sequence=None,
        first_previous_hash=None,
        broken=False,
    ) == (True, "EMPTY")


def test_duplicate_event_idempotency_is_bound_to_same_origin():
    from types import SimpleNamespace
    from app.api.routes.ingest import event_origin_matches

    event = SimpleNamespace(collector_id=7, source_id=9)
    assert event_origin_matches(event, 7, 9) is True
    assert event_origin_matches(event, 8, 9) is False
    assert event_origin_matches(event, 7, 10) is False
