from pathlib import Path
import sys

import pytest
from pydantic import ValidationError

from app.schemas.telemetry import HeartbeatRequest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT / "collectors" / "syslog"))
from syslog_receiver import parse_syslog  # noqa: E402


def test_heartbeat_accepts_endpoint_identity_metadata():
    hb = HeartbeatRequest(
        status="ONLINE",
        hostname="  FINANCE-PC-01  ",
        ip_address="192.168.1.25",
        operating_system="Windows 11",
        version="1.3.0",
        queue_size=2,
    )
    assert hb.hostname == "FINANCE-PC-01"
    assert hb.ip_address == "192.168.1.25"
    assert hb.version == "1.3.0"


def test_heartbeat_rejects_invalid_ip():
    with pytest.raises(ValidationError):
        HeartbeatRequest(ip_address="999.10.10.1")


def test_rfc5424_syslog_parser_preserves_message_and_metadata():
    parsed = parse_syslog("<34>1 2026-09-12T18:00:00Z fw01 app 123 ID47 - blocked connection")
    assert parsed["format"] == "RFC5424"
    assert parsed["hostname"] == "fw01"
    assert parsed["app_name"] == "app"
    assert parsed["process_id"] == "123"
    assert parsed["severity"] == "CRITICAL"
    assert "blocked connection" in parsed["raw"]


def test_rfc3164_syslog_parser():
    parsed = parse_syslog("<13>Sep 12 18:00:00 router01 sshd[77]: Failed login")
    assert parsed["format"] == "RFC3164"
    assert parsed["hostname"] == "router01"
    assert parsed["app_name"] == "sshd"
    assert parsed["process_id"] == "77"
    assert parsed["message"] == "Failed login"


def test_windows_agent_source_contains_stage2_reliability_guards():
    source = (PROJECT_ROOT / "collectors" / "windows" / "service" / "DigitalBlackBoxCollectorService.cs").read_text(encoding="utf-8")
    assert 'public const string AgentVersion = "1.4.5";' in source
    assert "EventRecordID > " in source
    assert "EvidenceSpool" in source
    assert "FILE_MONITOR_OVERFLOW" in source
    assert "FILE_MODIFIED" in source
    assert "NETWORK_CONNECTED" in source
    assert "USER_LOGON" in source
    assert "WINDOWS_SECURITY_LOG_RESET_DETECTED" in source
    # Regression guard for the old generated C# escaping failure.
    assert "TrimEnd('\\\\') + \"\\\\\"" not in source
