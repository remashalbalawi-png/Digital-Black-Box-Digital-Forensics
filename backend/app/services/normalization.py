from __future__ import annotations

from typing import Any


# Historical Windows Security mappings. New Windows Agent versions already send
# a stable event_type; these mappings remain for older/raw Windows sources.
WINDOWS_EVENT_MAP = {
    "4625": ("LOGIN_FAILED", "AUTHENTICATION", "MEDIUM", "DENY"),
    "4634": ("SESSION_LOGOFF", "AUTHENTICATION", "INFO", "LOGOFF"),
    "4647": ("USER_INITIATED_LOGOFF", "AUTHENTICATION", "INFO", "LOGOFF"),
    "4648": ("EXPLICIT_CREDENTIALS_LOGON", "AUTHENTICATION", "MEDIUM", "AUTHENTICATE"),
    "4672": ("SPECIAL_PRIVILEGES_ASSIGNED", "PRIVILEGE", "MEDIUM", "ASSIGN"),
    "4688": ("PROCESS_CREATED", "PROCESS", "INFO", "CREATE"),
    "4697": ("SERVICE_INSTALLED", "PERSISTENCE", "HIGH", "CREATE"),
    "4698": ("SCHEDULED_TASK_CREATED", "PERSISTENCE", "MEDIUM", "CREATE"),
    "4699": ("SCHEDULED_TASK_DELETED", "PERSISTENCE", "MEDIUM", "DELETE"),
    "4702": ("SCHEDULED_TASK_UPDATED", "PERSISTENCE", "MEDIUM", "MODIFY"),
    "4719": ("AUDIT_POLICY_CHANGED", "DEFENSE_EVASION", "HIGH", "MODIFY"),
    "4720": ("USER_CREATED", "IDENTITY", "HIGH", "CREATE"),
    "4722": ("USER_ENABLED", "IDENTITY", "MEDIUM", "ENABLE"),
    "4723": ("PASSWORD_CHANGE_ATTEMPT", "IDENTITY", "MEDIUM", "MODIFY"),
    "4724": ("PASSWORD_RESET_ATTEMPT", "IDENTITY", "HIGH", "MODIFY"),
    "4725": ("USER_DISABLED", "IDENTITY", "HIGH", "DISABLE"),
    "4726": ("USER_DELETED", "IDENTITY", "HIGH", "DELETE"),
    "4728": ("GLOBAL_GROUP_MEMBER_ADDED", "IDENTITY", "HIGH", "ADD"),
    "4729": ("GLOBAL_GROUP_MEMBER_REMOVED", "IDENTITY", "HIGH", "REMOVE"),
    "4732": ("LOCAL_GROUP_MEMBER_ADDED", "IDENTITY", "HIGH", "ADD"),
    "4733": ("LOCAL_GROUP_MEMBER_REMOVED", "IDENTITY", "HIGH", "REMOVE"),
    "4738": ("USER_ACCOUNT_CHANGED", "IDENTITY", "MEDIUM", "MODIFY"),
    "4740": ("ACCOUNT_LOCKED", "AUTHENTICATION", "MEDIUM", "LOCK"),
    "4657": ("REGISTRY_VALUE_MODIFIED", "REGISTRY", "MEDIUM", "MODIFY"),
    "4660": ("OBJECT_DELETED", "FILE_SYSTEM", "MEDIUM", "DELETE"),
    "4946": ("FIREWALL_RULE_ADDED", "NETWORK", "HIGH", "CREATE"),
    "4947": ("FIREWALL_RULE_MODIFIED", "NETWORK", "HIGH", "MODIFY"),
    "4948": ("FIREWALL_RULE_DELETED", "NETWORK", "HIGH", "DELETE"),
    "5156": ("NETWORK_CONNECTION_ALLOWED", "NETWORK", "INFO", "ALLOW"),
    "5157": ("NETWORK_CONNECTION_BLOCKED", "NETWORK", "MEDIUM", "DENY"),
    "1102": ("AUDIT_LOG_CLEARED", "DEFENSE_EVASION", "CRITICAL", "CLEAR"),
}

WINDOWS_LOGON_TYPES = {
    "2": ("INTERACTIVE_LOGON", "LOW", "ALLOW"),
    "3": ("NETWORK_LOGON", "LOW", "ALLOW"),
    "4": ("BATCH_LOGON", "INFO", "ALLOW"),
    "5": ("SERVICE_LOGON", "INFO", "ALLOW"),
    "7": ("WORKSTATION_UNLOCK", "LOW", "UNLOCK"),
    "8": ("NETWORK_CLEARTEXT_LOGON", "MEDIUM", "ALLOW"),
    "9": ("NEW_CREDENTIALS_LOGON", "LOW", "ALLOW"),
    "10": ("REMOTE_INTERACTIVE_LOGON", "MEDIUM", "ALLOW"),
    "11": ("CACHED_INTERACTIVE_LOGON", "LOW", "ALLOW"),
    "12": ("CACHED_REMOTE_INTERACTIVE_LOGON", "MEDIUM", "ALLOW"),
    "13": ("CACHED_UNLOCK", "LOW", "UNLOCK"),
}

WINDOWS_FAILED_LOGON_TYPES = {
    "2": "FAILED_INTERACTIVE_LOGON",
    "3": "FAILED_NETWORK_LOGON",
    "4": "FAILED_BATCH_LOGON",
    "5": "FAILED_SERVICE_LOGON",
    "7": "FAILED_UNLOCK",
    "8": "FAILED_NETWORK_CLEARTEXT_LOGON",
    "9": "FAILED_NEW_CREDENTIALS_LOGON",
    "10": "FAILED_REMOTE_INTERACTIVE_LOGON",
    "11": "FAILED_CACHED_INTERACTIVE_LOGON",
}

LINUX_HINTS = [
    ("failed password", ("SSH_LOGIN_FAILED", "AUTHENTICATION", "MEDIUM", "DENY")),
    ("accepted password", ("SSH_LOGIN_SUCCESS", "AUTHENTICATION", "LOW", "ALLOW")),
    ("accepted publickey", ("SSH_LOGIN_SUCCESS", "AUTHENTICATION", "LOW", "ALLOW")),
    ("sudo", ("SUDO_ACTIVITY", "PRIVILEGE", "MEDIUM", "EXECUTE")),
    ("new user", ("USER_CREATED", "IDENTITY", "HIGH", "CREATE")),
]

# Stable taxonomy used by the balanced Windows Agent. The backend enforces these
# values so a malformed/semi-old client cannot accidentally place an event in a
# misleading category. Raw source evidence remains untouched in raw_event.
CANONICAL_EVENT_RULES: dict[str, tuple[str, str, str]] = {
    "FILE_CREATED": ("FILE_SYSTEM", "LOW", "CREATE"),
    "FILE_OPENED": ("FILE_SYSTEM", "LOW", "OPEN"),
    "FILE_MODIFIED": ("FILE_SYSTEM", "LOW", "MODIFY"),
    "FILE_RENAMED": ("FILE_SYSTEM", "LOW", "RENAME"),
    "FILE_DELETED": ("FILE_SYSTEM", "MEDIUM", "DELETE"),
    "USER_LOGON": ("AUTHENTICATION", "LOW", "ALLOW"),
    "REMOTE_USER_LOGON": ("AUTHENTICATION", "MEDIUM", "ALLOW"),
    "USER_UNLOCKED": ("AUTHENTICATION", "LOW", "UNLOCK"),
    "USER_LOGON_FAILED": ("AUTHENTICATION", "MEDIUM", "DENY"),
    "REMOTE_USER_LOGON_FAILED": ("AUTHENTICATION", "MEDIUM", "DENY"),
    "USER_UNLOCK_FAILED": ("AUTHENTICATION", "MEDIUM", "DENY"),
    "USER_LOGOFF": ("AUTHENTICATION", "INFO", "LOGOFF"),
    "NETWORK_CONNECTED": ("NETWORK", "LOW", "CONNECT"),
    "NETWORK_DISCONNECTED": ("NETWORK", "LOW", "DISCONNECT"),
    "NETWORK_CHANGED": ("NETWORK", "LOW", "MODIFY"),
    "IP_CHANGED": ("NETWORK", "LOW", "MODIFY"),
    "FILE_MONITOR_OVERFLOW": ("COLLECTOR_HEALTH", "MEDIUM", "OBSERVE"),
}

# Legacy names that are unambiguous and safe to normalize going forward.
EVENT_TYPE_ALIASES = {
    "FILE_CHANGED": "FILE_MODIFIED",
}



def _clean(value: Any) -> Any:
    if isinstance(value, str):
        value = value.strip()
        return value or None
    return value



def _field(data: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = data.get(name)
        if value not in (None, "", "-"):
            return value
    return None



def _event_id(data: dict[str, Any]) -> str | None:
    value = _field(data, "event_id", "EventID", "eventId")
    return str(value) if value is not None else None



def _parse_access_mask(value: Any) -> int | None:
    if value is None:
        return None
    try:
        text = str(value).strip().lower()
        return int(text, 16) if text.startswith("0x") else int(text)
    except (TypeError, ValueError):
        return None



def _to_int(value: Any) -> int | None:
    if value in (None, "", "-"):
        return None
    try:
        text = str(value).strip()
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return None



def _canonical_code(value: Any, fallback: str | None = None, max_length: int = 100) -> str | None:
    cleaned = _clean(value)
    if cleaned is None:
        return fallback
    return str(cleaned).upper().replace(" ", "_")[:max_length]



def classify_windows_event(normalized_data: dict[str, Any]) -> tuple[str, str, str, str]:
    """Classify a raw/historical Windows Security event."""
    event_id = _event_id(normalized_data)
    if not event_id:
        return ("WINDOWS_SECURITY_EVENT", "WINDOWS", "INFO", "OBSERVE")

    if event_id == "4624":
        logon_type = str(_field(normalized_data, "LogonType", "logon_type") or "")
        event_type, severity, action = WINDOWS_LOGON_TYPES.get(
            logon_type, ("LOGIN_SUCCESS", "LOW", "ALLOW")
        )
        return (event_type, "AUTHENTICATION", severity, action)

    if event_id == "4625":
        logon_type = str(_field(normalized_data, "LogonType", "logon_type") or "")
        event_type = WINDOWS_FAILED_LOGON_TYPES.get(logon_type, "LOGIN_FAILED")
        return (event_type, "AUTHENTICATION", "MEDIUM", "DENY")

    if event_id == "4663":
        object_type = str(_field(normalized_data, "ObjectType", "object_type") or "").lower()
        access_mask = _parse_access_mask(_field(normalized_data, "AccessMask", "access_mask"))
        if object_type == "key":
            return ("REGISTRY_ACCESS", "REGISTRY", "INFO", "ACCESS")
        if access_mask is not None:
            if access_mask & 0x00010000 or access_mask & 0x00000040:
                return ("FILE_DELETE_REQUESTED", "FILE_SYSTEM", "MEDIUM", "DELETE")
            if access_mask & (0x00000002 | 0x00000004 | 0x00000010 | 0x00000100):
                return ("FILE_WRITE", "FILE_SYSTEM", "LOW", "WRITE")
            if access_mask & (0x00000001 | 0x00000008 | 0x00000080):
                return ("FILE_READ", "FILE_SYSTEM", "INFO", "READ")
        return ("FILE_ACCESS", "FILE_SYSTEM", "INFO", "ACCESS")

    mapped = WINDOWS_EVENT_MAP.get(event_id)
    if mapped:
        return mapped
    return ("WINDOWS_SECURITY_EVENT", "WINDOWS", "INFO", "OBSERVE")



def derive_windows_target(normalized_data: dict[str, Any]) -> str | None:
    """Return the most useful Windows investigation target."""
    value = _field(
        normalized_data,
        "display_change",
        "path",
        "ObjectName",
        "object_name",
        "NewProcessName",
        "ProcessName",
        "ServiceName",
        "ServiceFileName",
        "TaskName",
        "TargetUserName",
        "TargetDomainName",
        "MemberName",
        "GroupName",
    )
    return str(value) if value not in (None, "", "-") else None



def derive_display_event_type(
    source_type: str,
    stored_event_type: str,
    normalized_data: dict[str, Any] | None,
) -> str:
    """Return a stable display type without mutating preserved evidence.

    New balanced agents explicitly provide normalized_event_type. Historical raw
    Windows rows can still be refined by Event ID/LogonType.
    """
    data = normalized_data or {}
    explicit = _canonical_code(data.get("normalized_event_type"))
    if explicit:
        return EVENT_TYPE_ALIASES.get(explicit, explicit)

    stored = _canonical_code(stored_event_type, "GENERIC_EVENT") or "GENERIC_EVENT"
    stored = EVENT_TYPE_ALIASES.get(stored, stored)

    # Stable collector-produced event types must not be reclassified by generic
    # Windows Event ID logic (e.g. USER_LOGON should stay USER_LOGON).
    if stored in CANONICAL_EVENT_RULES:
        return stored

    if (source_type or "").upper() == "WINDOWS" and data:
        event_id = _event_id(data)
        if event_id and event_id not in {"FSWATCH", "AGENT"}:
            return classify_windows_event(data)[0]
    return stored



def derive_source_event_id(normalized_data: dict[str, Any] | None) -> str | None:
    """Return source-native event identifier (e.g. Windows Event ID)."""
    if not normalized_data:
        return None
    return _event_id(normalized_data)



def derive_activity_target(
    source_type: str,
    event_type: str,
    normalized_data: dict[str, Any] | None,
    *,
    process_name: str | None = None,
    source_ip: str | None = None,
    destination_ip: str | None = None,
) -> str | None:
    """Return a compact, investigation-friendly target for event lists."""
    data = normalized_data or {}
    code = _canonical_code(event_type, "GENERIC_EVENT") or "GENERIC_EVENT"
    code = EVENT_TYPE_ALIASES.get(code, code)

    if code.startswith("FILE_"):
        value = _field(data, "display_change", "path", "new_path", "ObjectName", "object_name")
        return str(value) if value not in (None, "", "-") else None

    if code.startswith("NETWORK_") or code == "IP_CHANGED":
        ssid = _field(data, "new_ssid", "ssid", "old_ssid")
        adapter = _field(data, "new_adapter_name", "adapter_name", "old_adapter_name")
        ip_value = _field(data, "new_ipv4", "ipv4", "old_ipv4") or source_ip
        parts = [str(value) for value in (ssid, adapter, ip_value) if value not in (None, "", "-")]
        return " · ".join(dict.fromkeys(parts)) if parts else None

    if code in {
        "USER_LOGON",
        "REMOTE_USER_LOGON",
        "USER_UNLOCKED",
        "USER_LOGON_FAILED",
        "REMOTE_USER_LOGON_FAILED",
        "USER_UNLOCK_FAILED",
        "USER_LOGOFF",
    }:
        value = _field(data, "username", "TargetUserName", "SubjectUserName", "WorkstationName", "IpAddress")
        return str(value) if value not in (None, "", "-") else None

    if (source_type or "").upper() == "WINDOWS":
        target = derive_windows_target(data)
        if target:
            return target
    return process_name or destination_ip or source_ip



def _build_common_fields(event_type: str, data: dict[str, Any]) -> dict[str, Any]:
    """Build normalized investigator fields while preserving source-specific data."""
    common: dict[str, Any] = {}

    event_id = _event_id(data)
    record_id = _field(data, "record_id", "EventRecordID", "event_record_id")
    if event_id is not None:
        common["source_event_id"] = event_id
    if record_id is not None:
        common["source_record_id"] = record_id

    if event_type.startswith("FILE_"):
        for target, names in {
            "file_name": ("file_name", "new_name"),
            "path": ("path", "new_path", "ObjectName", "object_name"),
            "old_name": ("old_name",),
            "old_path": ("old_path", "old_object_name"),
            "new_name": ("new_name", "file_name"),
            "new_path": ("new_path", "path", "ObjectName", "object_name"),
            "object_kind": ("object_kind", "ObjectType"),
            "display_change": ("display_change",),
        }.items():
            value = _field(data, *names)
            if value is not None:
                common[target] = value

    elif event_type.startswith("NETWORK_") or event_type == "IP_CHANGED":
        for target, names in {
            "adapter_id": ("adapter_id",),
            "adapter_name": ("new_adapter_name", "adapter_name", "old_adapter_name"),
            "adapter_description": ("adapter_description",),
            "ssid": ("new_ssid", "ssid", "old_ssid"),
            "ipv4": ("new_ipv4", "ipv4", "old_ipv4"),
            "old_ipv4": ("old_ipv4",),
            "new_ipv4": ("new_ipv4",),
            "old_ssid": ("old_ssid",),
            "new_ssid": ("new_ssid",),
            "gateway": ("gateway",),
            "mac_address": ("mac_address",),
        }.items():
            value = _field(data, *names)
            if value is not None:
                common[target] = value

    elif event_type in {
        "USER_LOGON",
        "REMOTE_USER_LOGON",
        "USER_UNLOCKED",
        "USER_LOGON_FAILED",
        "REMOTE_USER_LOGON_FAILED",
        "USER_UNLOCK_FAILED",
        "USER_LOGOFF",
    }:
        for target, names in {
            "username": ("username", "TargetUserName", "SubjectUserName"),
            "domain": ("TargetDomainName", "SubjectDomainName"),
            "logon_type": ("LogonType", "logon_type"),
            "logon_id": ("TargetLogonId", "SubjectLogonId"),
            "linked_logon_id": ("TargetLinkedLogonId",),
            "workstation": ("WorkstationName",),
            "ip_address": ("IpAddress", "ClientAddress", "SourceNetworkAddress"),
            "authentication_package": ("AuthenticationPackageName",),
            "status": ("Status",),
            "sub_status": ("SubStatus",),
        }.items():
            value = _field(data, *names)
            if value is not None:
                common[target] = value

    sensor = _field(data, "sensor")
    evidence_source = _field(data, "evidence_source")
    forensic_strength = _field(data, "forensic_strength")
    actor_proven = data.get("actor_proven")
    if sensor is not None:
        common["sensor"] = sensor
    if evidence_source is not None:
        common["evidence_source"] = evidence_source
    if forensic_strength is not None:
        common["forensic_strength"] = forensic_strength
    if actor_proven is not None:
        common["actor_proven"] = bool(actor_proven)

    return common



def normalize_event(source_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Create a stable common event shape without destroying source evidence."""
    source_type = (source_type or "OTHER").upper()
    normalized_data = dict(payload.get("normalized_data") or {})
    raw = str(payload.get("raw_event") or "")

    event_type = _canonical_code(payload.get("event_type"))
    if event_type:
        event_type = EVENT_TYPE_ALIASES.get(event_type, event_type)
    category = _canonical_code(payload.get("category"))
    severity = _canonical_code(payload.get("severity"), max_length=20)
    action = _canonical_code(payload.get("action"))

    # Prefer the balanced agent's explicit classification. It has already
    # applied collection-side noise filtering and forensic attribution rules.
    explicit_agent_type = _canonical_code(normalized_data.get("normalized_event_type"))
    if explicit_agent_type:
        event_type = EVENT_TYPE_ALIASES.get(explicit_agent_type, explicit_agent_type)

    if source_type == "WINDOWS":
        event_id = _event_id(normalized_data)
        if event_id is not None:
            normalized_data.setdefault("event_id", event_id)
            mapped = classify_windows_event(normalized_data)
            event_type = event_type or mapped[0]
            category = category or mapped[1]
            severity = severity or mapped[2]
            action = action or mapped[3]

    if source_type == "LINUX":
        lowered = raw.lower()
        for marker, mapped in LINUX_HINTS:
            if marker in lowered:
                event_type = event_type or mapped[0]
                category = category or mapped[1]
                severity = severity or mapped[2]
                action = action or mapped[3]
                break

    event_type = _canonical_code(event_type, "GENERIC_EVENT") or "GENERIC_EVENT"
    event_type = EVENT_TYPE_ALIASES.get(event_type, event_type)

    # Current Digital Black Box event types have canonical category/severity/action.
    rule = CANONICAL_EVENT_RULES.get(event_type)
    if rule:
        category, severity, action = rule

    category = _canonical_code(category, "GENERAL") or "GENERAL"
    severity = _canonical_code(severity, "INFO", 20) or "INFO"
    if severity not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        severity = "INFO"
    action = _canonical_code(action)

    # Keep source data intact while appending a backend-owned common view used by
    # search/detail/timeline screens. This is part of the evidence hash at ingest.
    normalized_data["normalized_event_type"] = event_type
    normalized_data["category"] = category
    if action:
        normalized_data["action"] = action
    normalized_data["common"] = _build_common_fields(event_type, normalized_data)

    process_id = payload.get("process_id")
    if process_id is None:
        process_id = _to_int(_field(normalized_data, "NewProcessId", "ProcessId", "process_id"))

    source_ip = _clean(payload.get("source_ip")) or _clean(
        _field(
            normalized_data,
            "new_ipv4",
            "ipv4",
            "IpAddress",
            "ClientAddress",
            "SourceNetworkAddress",
            "SourceAddress",
            "source_ip",
        )
    )

    return {
        "event_type": event_type,
        "category": category,
        "severity": severity,
        "severity_score": payload.get("severity_score"),
        "hostname": _clean(payload.get("hostname")) or _clean(normalized_data.get("hostname")) or _clean(normalized_data.get("computer")),
        "username": _clean(payload.get("username")) or _clean(_field(normalized_data, "username", "TargetUserName", "SubjectUserName")),
        "source_ip": source_ip,
        "source_port": payload.get("source_port") or _field(normalized_data, "SourcePort", "source_port"),
        "destination_ip": _clean(payload.get("destination_ip")) or _clean(_field(normalized_data, "DestAddress", "DestinationAddress", "destination_ip")),
        "destination_port": payload.get("destination_port") or _field(normalized_data, "DestPort", "DestinationPort", "destination_port"),
        "action": action,
        "process_name": _clean(payload.get("process_name")) or _clean(_field(normalized_data, "NewProcessName", "ProcessName", "process_name")),
        "process_id": process_id,
        "session_id": _clean(payload.get("session_id")) or _clean(_field(normalized_data, "TargetLogonId", "SubjectLogonId", "session_id")),
        "normalized_data": normalized_data or None,
        "parser_name": _clean(payload.get("parser_name")) or f"{source_type.lower()}-generic",
        "parser_version": _clean(payload.get("parser_version")) or "1.1",
    }
