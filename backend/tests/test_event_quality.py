from pathlib import Path

import pytest
from pydantic import ValidationError

from app.schemas.telemetry import EventFilterDeviceOption, EventFilterOptions, EventFilterSourceOption, HeartbeatRequest


def test_heartbeat_accepts_dynamic_device_metadata():
    payload = HeartbeatRequest(
        status="ONLINE",
        hostname=" TEST-PC-02 ",
        ip_address="192.168.8.5",
        operating_system=" Windows 11 ",
        version="1.4.5",
    )
    assert payload.hostname == "TEST-PC-02"
    assert payload.ip_address == "192.168.8.5"
    assert payload.operating_system == "Windows 11"
    assert payload.version == "1.4.5"


def test_heartbeat_rejects_invalid_ip():
    with pytest.raises(ValidationError):
        HeartbeatRequest(ip_address="999.999.999.999")


def test_event_filter_options_shape_supports_device_and_source_counts():
    options = EventFilterOptions(
        devices=[EventFilterDeviceOption(id=1, name="TEST-PC-02", collector_type="WINDOWS", event_count=12)],
        sources=[EventFilterSourceOption(id=2, name="TEST-PC-02", source_type="WINDOWS", collector_id=1, event_count=12)],
        categories=["AUTHENTICATION"],
        event_types=["INTERACTIVE_LOGON"],
    )
    assert options.devices[0].event_count == 12
    assert options.sources[0].collector_id == 1


def test_windows_agent_source_uses_durable_single_sender_and_ignores_5156():
    project_root = Path(__file__).resolve().parents[2]
    source = (project_root / "collectors" / "windows" / "service" / "DigitalBlackBoxCollectorService.cs").read_text(encoding="utf-8")
    assert 'AgentVersion = "1.4.5"' in source
    assert "QueueForDelivery" in source
    assert "ShouldIgnorePath" in source
    assert "INGEST_CONFLICT" in source
    event_block = source.split("SecurityEventIds", 1)[1].split("};", 1)[0]
    assert "5156" not in event_block
    assert "5157" not in event_block
    assert "4624" in event_block
    assert "4625" in event_block
    assert "4663" in event_block
    assert "DiscoverBalancedMonitoringRoots" in source
    assert "CheckNetworkState" in source
    assert "IsDuplicateLinkedInteractiveLogon" in source
