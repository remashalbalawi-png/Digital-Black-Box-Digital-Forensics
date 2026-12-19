import os
from datetime import datetime

os.environ.setdefault("JWT_SECRET", "A" * 64)

from app.services.collector_security import generate_collector_api_key, hash_collector_api_key, verify_collector_api_key
from app.services.integrity import calculate_chain_hash, calculate_event_hash
from app.services.normalization import derive_activity_target, derive_display_event_type, derive_windows_target, normalize_event


def base_event(normalized_data):
    return {
        "event_uuid": "11111111-1111-1111-1111-111111111111",
        "source_uuid": "22222222-2222-2222-2222-222222222222",
        "collector_uuid": "33333333-3333-3333-3333-333333333333",
        "stream_uuid": "44444444-4444-4444-4444-444444444444",
        "event_type": "LOGIN_SUCCESS",
        "category": "AUTHENTICATION",
        "severity": "LOW",
        "severity_score": None,
        "hostname": "dc01",
        "username": "admin",
        "source_ip": "10.0.0.10",
        "source_port": None,
        "destination_ip": None,
        "destination_port": None,
        "action": "ALLOW",
        "process_name": None,
        "process_id": None,
        "session_id": None,
        "original_timestamp": datetime(2026, 1, 1, 10, 0, 0),
        "received_timestamp": datetime(2026, 1, 1, 10, 0, 1),
        "raw_event": "raw",
        "normalized_data": normalized_data,
        "parser_name": "test",
        "parser_version": "1.0",
        "ingestion_status": "STORED",
    }


def test_api_key_hash_verification():
    key = generate_collector_api_key()
    stored = hash_collector_api_key(key)
    assert key not in stored
    assert verify_collector_api_key(key, stored)
    assert not verify_collector_api_key(key + "x", stored)


def test_canonical_hash_ignores_json_key_order():
    a = calculate_event_hash(base_event({"a": 1, "b": 2}))
    b = calculate_event_hash(base_event({"b": 2, "a": 1}))
    assert a == b


def test_hash_changes_when_evidence_changes():
    a = calculate_event_hash(base_event({"user": "admin"}))
    b = calculate_event_hash(base_event({"user": "root"}))
    assert a != b


def test_chain_links_previous_hash():
    event_hash = calculate_event_hash(base_event({"x": 1}))
    first = calculate_chain_hash(1, event_hash, None)
    second = calculate_chain_hash(2, event_hash, first)
    assert first != second
    assert second != calculate_chain_hash(2, event_hash, "0" * 64)


def test_windows_normalization():
    value = normalize_event("WINDOWS", {
        "raw_event": "<Event />",
        "normalized_data": {"event_id": 4625},
    })
    assert value["event_type"] == "LOGIN_FAILED"
    assert value["category"] == "AUTHENTICATION"
    assert value["severity"] == "MEDIUM"


def test_linux_normalization():
    value = normalize_event("LINUX", {
        "raw_event": "sshd: Failed password for root from 10.0.0.4",
        "normalized_data": {},
    })
    assert value["event_type"] == "SSH_LOGIN_FAILED"
    assert value["severity"] == "MEDIUM"


def test_windows_logon_type_classification():
    service = normalize_event("WINDOWS", {
        "raw_event": "<Event />",
        "normalized_data": {"event_id": 4624, "LogonType": "5"},
    })
    assert service["event_type"] == "SERVICE_LOGON"
    assert service["severity"] == "INFO"

    remote = normalize_event("WINDOWS", {
        "raw_event": "<Event />",
        "normalized_data": {"event_id": 4624, "LogonType": "10"},
    })
    assert remote["event_type"] == "REMOTE_INTERACTIVE_LOGON"
    assert remote["severity"] == "MEDIUM"


def test_windows_failed_logon_type_classification():
    value = normalize_event("WINDOWS", {
        "raw_event": "<Event />",
        "normalized_data": {"event_id": 4625, "LogonType": "10"},
    })
    assert value["event_type"] == "FAILED_REMOTE_INTERACTIVE_LOGON"
    assert value["severity"] == "MEDIUM"


def test_windows_file_access_classification():
    write_event = normalize_event("WINDOWS", {
        "raw_event": "<Event />",
        "normalized_data": {
            "event_id": 4663,
            "ObjectType": "File",
            "ObjectName": r"C:\\Sensitive\\report.xlsx",
            "AccessMask": "0x2",
        },
    })
    assert write_event["event_type"] == "FILE_WRITE"
    assert write_event["category"] == "FILE_SYSTEM"

    delete_event = normalize_event("WINDOWS", {
        "raw_event": "<Event />",
        "normalized_data": {
            "event_id": 4663,
            "ObjectType": "File",
            "ObjectName": r"C:\\Sensitive\\report.xlsx",
            "AccessMask": "0x10000",
        },
    })
    assert delete_event["event_type"] == "FILE_DELETE_REQUESTED"
    assert delete_event["severity"] == "MEDIUM"


def test_presentation_refines_historical_4624_without_mutation():
    stored_type = "LOGIN_SUCCESS"
    data = {"event_id": 4624, "LogonType": "5"}
    assert derive_display_event_type("WINDOWS", stored_type, data) == "SERVICE_LOGON"
    assert stored_type == "LOGIN_SUCCESS"


def test_windows_activity_target():
    data = {"event_id": 4663, "ObjectName": r"C:\\Sensitive\\file.txt"}
    assert derive_windows_target(data) == r"C:\\Sensitive\\file.txt"


def test_filesystem_sensor_keeps_its_explicit_event_type():
    data = {"event_id": "FSWATCH", "change_type": "FILE_CREATED", "ObjectName": r"C:\\Temp\\a.txt"}
    assert derive_display_event_type("WINDOWS", "FILE_CREATED", data) == "FILE_CREATED"


def test_windows_network_connection_classification():
    value = normalize_event("WINDOWS", {
        "raw_event": "<Event />",
        "normalized_data": {"event_id": 5156, "SourceAddress": "10.0.0.2", "DestAddress": "8.8.8.8"},
    })
    assert value["event_type"] == "NETWORK_CONNECTION_ALLOWED"
    assert value["category"] == "NETWORK"



def test_balanced_agent_authentication_keeps_canonical_type():
    value = normalize_event("WINDOWS", {
        "event_type": "USER_LOGON",
        "category": "AUTHENTICATION",
        "severity": "LOW",
        "action": "ALLOW",
        "raw_event": "<Event />",
        "parser_name": "windows-authentication-balanced",
        "parser_version": "1.4.5",
        "normalized_data": {
            "event_id": 4624,
            "record_id": 1234,
            "LogonType": "2",
            "TargetUserName": "hassa",
            "TargetLogonId": "0xabc",
            "normalized_event_type": "USER_LOGON",
            "sensor": "Windows Security",
            "forensic_strength": "PRIMARY",
            "actor_proven": True,
        },
    })
    assert value["event_type"] == "USER_LOGON"
    assert value["category"] == "AUTHENTICATION"
    assert value["action"] == "ALLOW"
    assert value["normalized_data"]["common"]["username"] == "hassa"
    assert value["normalized_data"]["common"]["source_record_id"] == 1234
    assert derive_display_event_type("WINDOWS", value["event_type"], value["normalized_data"]) == "USER_LOGON"


def test_balanced_agent_file_rename_common_fields_and_target():
    value = normalize_event("WINDOWS", {
        "event_type": "FILE_RENAMED",
        "category": "FILE_SYSTEM",
        "severity": "LOW",
        "action": "RENAME",
        "raw_event": "{}",
        "parser_name": "windows-filesystem-watcher",
        "parser_version": "1.4.5",
        "normalized_data": {
            "event_id": "FSWATCH",
            "file_name": "report.txt",
            "path": r"C:\\Users\\User\\Documents\\report.txt",
            "old_name": "test.txt",
            "old_path": r"C:\\Users\\User\\Documents\\test.txt",
            "new_name": "report.txt",
            "new_path": r"C:\\Users\\User\\Documents\\report.txt",
            "display_change": "test.txt → report.txt",
            "object_kind": "FILE",
        },
    })
    common = value["normalized_data"]["common"]
    assert value["event_type"] == "FILE_RENAMED"
    assert common["old_name"] == "test.txt"
    assert common["new_name"] == "report.txt"
    assert common["display_change"] == "test.txt → report.txt"
    assert derive_activity_target("WINDOWS", value["event_type"], value["normalized_data"]) == "test.txt → report.txt"


def test_balanced_agent_network_common_fields_and_target():
    value = normalize_event("WINDOWS", {
        "event_type": "NETWORK_CONNECTED",
        "category": "NETWORK",
        "severity": "LOW",
        "action": "CONNECT",
        "raw_event": "{}",
        "normalized_data": {
            "event_id": "AGENT",
            "adapter_name": "Wi-Fi",
            "ipv4": "192.168.8.24",
            "ssid": "Office-WiFi",
            "sensor": "Windows Network State",
            "forensic_strength": "SUPPLEMENTAL",
        },
    })
    common = value["normalized_data"]["common"]
    assert value["event_type"] == "NETWORK_CONNECTED"
    assert value["source_ip"] == "192.168.8.24"
    assert common["ssid"] == "Office-WiFi"
    target = derive_activity_target("WINDOWS", value["event_type"], value["normalized_data"], source_ip=value["source_ip"])
    assert "Office-WiFi" in target
    assert "Wi-Fi" in target
    assert "192.168.8.24" in target


def test_legacy_file_changed_is_normalized_to_file_modified():
    value = normalize_event("WINDOWS", {
        "event_type": "FILE_CHANGED",
        "category": "FILE_SYSTEM",
        "raw_event": "{}",
        "normalized_data": {"event_id": "FSWATCH", "path": r"C:\\Users\\User\\Documents\\a.txt"},
    })
    assert value["event_type"] == "FILE_MODIFIED"
    assert value["action"] == "MODIFY"
