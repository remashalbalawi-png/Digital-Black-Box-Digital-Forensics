from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


DevicePlatform = Literal["WINDOWS", "LINUX"]
ManualConnectorType = Literal["SYSLOG", "API", "CUSTOM"]
CollectorType = Literal["WINDOWS", "LINUX", "SYSLOG", "API", "CUSTOM"]
SourceType = Literal["WINDOWS", "LINUX", "FIREWALL", "DATABASE", "APPLICATION", "AUTHENTICATION", "NETWORK", "CLOUD", "OTHER"]
ExternalSourceType = Literal["FIREWALL", "DATABASE", "APPLICATION", "AUTHENTICATION", "NETWORK", "CLOUD", "OTHER"]
Severity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _trim_required(value):
    return value.strip() if isinstance(value, str) else value


def _trim_optional(value):
    if not isinstance(value, str):
        return value
    value = value.strip()
    return value or None


def _trim_update_name(value):
    if value is None:
        raise ValueError("Name cannot be null")
    return _trim_required(value)


def _valid_ip(value):
    value = _trim_optional(value)
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("Invalid IP address") from exc


def _valid_uuid(value):
    value = _trim_required(value)
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Invalid UUID") from exc


class ManagedDeviceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    platform: DevicePlatform
    environment: str | None = Field(default=None, max_length=100)
    description: str | None = Field(default=None, max_length=1000)

    @field_validator("name", mode="before")
    @classmethod
    def trim_name(cls, value):
        return _trim_required(value)

    @field_validator("environment", "description", mode="before")
    @classmethod
    def trim_optional_strings(cls, value):
        return _trim_optional(value)


class CollectorCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    collector_type: ManualConnectorType
    description: str | None = Field(default=None, max_length=1000)
    metadata: dict[str, Any] | None = None

    @field_validator("name", mode="before")
    @classmethod
    def trim_name(cls, value):
        return _trim_required(value)

    @field_validator("description", mode="before")
    @classmethod
    def trim_description(cls, value):
        return _trim_optional(value)


class CollectorUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    version: str | None = Field(default=None, max_length=50)
    description: str | None = Field(default=None, max_length=1000)
    status: Literal["ONLINE", "OFFLINE", "DEGRADED", "DISABLED", "UNKNOWN"] | None = None
    metadata: dict[str, Any] | None = None

    @field_validator("name", mode="before")
    @classmethod
    def trim_name(cls, value):
        return _trim_update_name(value)

    @field_validator("hostname", "version", "description", mode="before")
    @classmethod
    def trim_optional_strings(cls, value):
        return _trim_optional(value)

    @field_validator("ip_address", mode="before")
    @classmethod
    def validate_ip(cls, value):
        return _valid_ip(value)


class CollectorOut(BaseModel):
    id: int
    collector_uuid: str
    name: str
    collector_type: str
    hostname: str | None
    ip_address: str | None
    version: str | None
    description: str | None = None
    status: str
    effective_status: str
    last_seen_at: datetime | None
    source_count: int = 0
    primary_source_uuid: str | None = None
    primary_source_name: str | None = None
    operating_system: str | None = None
    environment: str | None = None
    last_event_at: datetime | None = None
    event_count: int = 0
    integrity_status: str | None = None
    created_at: datetime


class CollectorCreateResult(CollectorOut):
    api_key: str


class CollectorKeyResult(BaseModel):
    collector_uuid: str
    api_key: str


class LogSourceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    source_type: ExternalSourceType
    collector_id: int = Field(gt=0)
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    environment: str | None = Field(default=None, max_length=100)
    description: str | None = Field(default=None, max_length=1000)
    metadata: dict[str, Any] | None = None

    @field_validator("name", mode="before")
    @classmethod
    def trim_name(cls, value):
        return _trim_required(value)

    @field_validator("hostname", "environment", "description", mode="before")
    @classmethod
    def trim_optional_strings(cls, value):
        return _trim_optional(value)

    @field_validator("ip_address", mode="before")
    @classmethod
    def validate_ip(cls, value):
        return _valid_ip(value)


class LogSourceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    operating_system: str | None = Field(default=None, max_length=150)
    environment: str | None = Field(default=None, max_length=100)
    description: str | None = Field(default=None, max_length=1000)
    is_active: bool | None = None
    metadata: dict[str, Any] | None = None

    @field_validator("name", mode="before")
    @classmethod
    def trim_name(cls, value):
        return _trim_update_name(value)

    @field_validator("hostname", "operating_system", "environment", "description", mode="before")
    @classmethod
    def trim_strings(cls, value):
        return _trim_optional(value)

    @field_validator("ip_address", mode="before")
    @classmethod
    def validate_ip(cls, value):
        return _valid_ip(value)


class LogSourceOut(BaseModel):
    id: int
    source_uuid: str
    name: str
    source_type: str
    hostname: str | None
    ip_address: str | None
    operating_system: str | None
    environment: str | None
    description: str | None
    is_active: bool
    last_event_at: datetime | None
    collector_id: int | None
    collector_name: str | None
    stream_id: int | None
    stream_uuid: str | None
    created_at: datetime


class SourceLinkRequest(BaseModel):
    collector_id: int = Field(gt=0)
    is_primary: bool = True
    enabled: bool = True


class ManagedDeviceCreateResult(BaseModel):
    collector: CollectorOut
    source: LogSourceOut
    enrollment_token: str
    expires_at: datetime


class EventIngestRequest(BaseModel):
    source_uuid: str
    event_uuid: str | None = None
    event_type: str | None = Field(default=None, max_length=100)
    category: str | None = Field(default=None, max_length=100)
    severity: Severity | None = None
    severity_score: int | None = Field(default=None, ge=0, le=100)
    hostname: str | None = Field(default=None, max_length=255)
    username: str | None = Field(default=None, max_length=255)
    source_ip: str | None = Field(default=None, max_length=45)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_ip: str | None = Field(default=None, max_length=45)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    action: str | None = Field(default=None, max_length=100)
    process_name: str | None = Field(default=None, max_length=255)
    process_id: int | None = Field(default=None, ge=0)
    session_id: str | None = Field(default=None, max_length=255)
    original_timestamp: datetime | None = None
    raw_event: str = Field(min_length=1)
    normalized_data: dict[str, Any] | None = None
    parser_name: str | None = Field(default=None, max_length=100)
    parser_version: str | None = Field(default=None, max_length=50)

    @field_validator("source_uuid", mode="before")
    @classmethod
    def validate_source_uuid(cls, value):
        return _valid_uuid(value)

    @field_validator("event_uuid", mode="before")
    @classmethod
    def validate_event_uuid(cls, value):
        return None if value in (None, "") else _valid_uuid(value)

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def validate_ips(cls, value):
        return _valid_ip(value)

    @field_validator("event_type", "category", "hostname", "username", "action", "process_name", "session_id", "parser_name", "parser_version", mode="before")
    @classmethod
    def trim_optional_strings(cls, value):
        return _trim_optional(value)


class EventIngestResult(BaseModel):
    accepted: bool
    duplicate: bool
    event_id: int
    event_uuid: str
    stream_uuid: str
    sequence_number: int
    event_hash: str
    chain_hash: str
    received_timestamp: datetime


class HeartbeatRequest(BaseModel):
    status: Literal["ONLINE", "DEGRADED"] = "ONLINE"
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    operating_system: str | None = Field(default=None, max_length=150)
    version: str | None = Field(default=None, max_length=50)
    events_per_minute: int | None = Field(default=None, ge=0)
    queue_size: int | None = Field(default=None, ge=0)
    cpu_usage: float | None = Field(default=None, ge=0, le=100)
    memory_usage: float | None = Field(default=None, ge=0, le=100)
    disk_usage: float | None = Field(default=None, ge=0, le=100)
    details: dict[str, Any] | None = None

    @field_validator("hostname", "operating_system", "version", mode="before")
    @classmethod
    def trim_identity_strings(cls, value):
        return _trim_optional(value)

    @field_validator("ip_address", mode="before")
    @classmethod
    def validate_heartbeat_ip(cls, value):
        return _valid_ip(value)


class HeartbeatResult(BaseModel):
    collector_uuid: str
    status: str
    server_time: datetime


class CollectorLinkedSourceOut(BaseModel):
    source_uuid: str
    name: str
    source_type: str
    hostname: str | None
    ip_address: str | None
    is_active: bool


class EventListItem(BaseModel):
    id: int
    event_uuid: str
    event_type: str
    display_event_type: str
    source_event_id: str | None
    activity_target: str | None
    category: str | None
    severity: str
    hostname: str | None
    username: str | None
    source_ip: str | None
    destination_ip: str | None
    original_timestamp: datetime | None
    received_timestamp: datetime
    source_id: int
    source_name: str
    source_type: str
    collector_id: int
    collector_name: str
    collector_type: str
    sensor: str | None = None
    evidence_strength: str | None = None
    sequence_number: int | None
    verification_status: str | None


class EventFilterDeviceOption(BaseModel):
    id: int
    name: str
    collector_type: str
    event_count: int = 0


class EventFilterSourceOption(BaseModel):
    id: int
    name: str
    source_type: str
    collector_id: int | None = None
    event_count: int = 0


class EventFilterOptions(BaseModel):
    devices: list[EventFilterDeviceOption]
    sources: list[EventFilterSourceOption]
    categories: list[str]
    event_types: list[str]


class EventListResponse(BaseModel):
    items: list[EventListItem]
    total: int
    page: int
    limit: int


class EventDetail(EventListItem):
    source_port: int | None
    destination_port: int | None
    action: str | None
    process_name: str | None
    process_id: int | None
    session_id: str | None
    raw_event: str
    normalized_data: dict[str, Any] | None
    parser_name: str | None
    parser_version: str | None
    ingestion_status: str
    stream_uuid: str
    stream_name: str
    event_hash: str | None
    previous_hash: str | None
    chain_hash: str | None
    hash_algorithm: str | None
    last_verified_at: datetime | None


class IntegrityStreamOut(BaseModel):
    id: int
    stream_uuid: str
    name: str
    source_name: str
    source_type: str
    collector_name: str | None
    current_sequence: int
    hash_algorithm: str
    last_chain_hash: str | None
    last_checkpoint_hash: str | None
    status: str
    valid_records: int
    invalid_records: int
    unverified_records: int
    checkpoint_count: int
    last_verified_at: datetime | None
    first_sequence: int | None = None
    history_complete: bool = True
    history_status: Literal["COMPLETE", "PARTIAL", "BROKEN", "EMPTY"] = "COMPLETE"


class VerificationIssue(BaseModel):
    sequence_number: int | None = None
    event_id: int | None = None
    event_uuid: str | None = None
    code: str
    message: str


class IntegrityVerifyResult(BaseModel):
    stream_id: int
    stream_uuid: str
    checked_records: int
    valid: bool
    verified_at: datetime
    first_sequence: int | None
    last_sequence: int | None
    history_complete: bool = True
    history_status: Literal["COMPLETE", "PARTIAL", "BROKEN", "EMPTY"] = "COMPLETE"
    baseline_sequence: int | None = None
    issues: list[VerificationIssue]


class TelemetryDashboard(BaseModel):
    events_total: int
    events_today: int
    events_last_hour: int
    critical_events: int
    collectors_total: int
    collectors_online: int
    collectors_offline: int
    collectors_degraded: int
    sources_total: int
    sources_active: int
    integrity_invalid: int
    integrity_unverified: int
    events_by_severity: dict[str, int]
    recent_sources: list[dict[str, Any]]


class EnrollmentTokenResult(BaseModel):
    collector_uuid: str
    enrollment_token: str
    expires_at: datetime


class CollectorEnrollmentRequest(BaseModel):
    enrollment_token: str = Field(min_length=10, max_length=200)
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    operating_system: str | None = Field(default=None, max_length=150)
    version: str | None = Field(default=None, max_length=50)

    @field_validator("enrollment_token", mode="before")
    @classmethod
    def trim_token(cls, value):
        return _trim_required(value)

    @field_validator("hostname", "operating_system", "version", mode="before")
    @classmethod
    def trim_optional_strings(cls, value):
        return _trim_optional(value)

    @field_validator("ip_address", mode="before")
    @classmethod
    def validate_ip(cls, value):
        return _valid_ip(value)


class CollectorEnrollmentResult(BaseModel):
    collector_uuid: str
    source_uuid: str
    api_key: str
    collector_name: str
    source_name: str
    server_time: datetime
