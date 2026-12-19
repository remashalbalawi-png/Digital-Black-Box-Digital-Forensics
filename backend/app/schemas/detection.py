from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field


class SensitiveAssetCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    match_type: str = Field(default="PATH_PREFIX", pattern="^(PATH_PREFIX|GLOB|FILENAME)$")
    pattern: str = Field(min_length=1, max_length=1000)
    risk_score: int = Field(default=30, ge=1, le=100)
    severity: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    description: Optional[str] = Field(default=None, max_length=1000)


class SensitiveAssetOut(SensitiveAssetCreate):
    id: int
    is_active: bool
    created_at: datetime


class SensitiveAssetUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=200)
    match_type: Optional[str] = Field(default=None, pattern="^(PATH_PREFIX|GLOB|FILENAME)$")
    pattern: Optional[str] = Field(default=None, min_length=1, max_length=1000)
    risk_score: Optional[int] = Field(default=None, ge=1, le=100)
    severity: Optional[str] = Field(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    description: Optional[str] = Field(default=None, max_length=1000)
    is_active: Optional[bool] = None


class DetectionRuleUpdate(BaseModel):
    is_enabled: Optional[bool] = None
    risk_score: Optional[int] = Field(default=None, ge=1, le=100)
    severity: Optional[str] = Field(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    config: Optional[dict[str, Any]] = None


class DetectionRuleOut(BaseModel):
    id: int
    code: str
    name: str
    description: Optional[str]
    rule_type: str
    severity: str
    risk_score: int
    is_enabled: bool
    config: Optional[dict[str, Any]]


class BaselineOut(BaseModel):
    id: int
    subject_type: str
    subject_key: str
    sample_count: int
    known_hosts: list[str] = []
    known_networks: list[str] = []
    usual_start_hour: Optional[int]
    usual_end_hour: Optional[int]
    calculated_at: datetime


class IncidentSummary(BaseModel):
    id: int
    incident_number: str
    title: str
    status: str
    severity: str
    risk_score: int
    username: Optional[str]
    hostname: Optional[str]
    case_id: Optional[int]
    first_seen_at: datetime
    last_seen_at: datetime
    event_count: int
    rule_count: int


class IncidentEventOut(BaseModel):
    event_id: int
    event_type: str
    category: Optional[str]
    severity: str
    hostname: Optional[str]
    username: Optional[str]
    action: Optional[str]
    activity_target: Optional[str]
    original_timestamp: Optional[datetime]
    received_timestamp: datetime
    contribution_score: int
    reason: Optional[str]


class RuleHitOut(BaseModel):
    id: int
    rule_code: str
    event_id: Optional[int]
    score: int
    details: Optional[dict[str, Any]]
    created_at: datetime


class IncidentDetail(IncidentSummary):
    summary: Optional[str]
    events: list[IncidentEventOut]
    rule_hits: list[RuleHitOut]


class IncidentStatusUpdate(BaseModel):
    status: str = Field(pattern="^(OPEN|INVESTIGATING|CONTAINED|RESOLVED|FALSE_POSITIVE)$")


class IncidentCaseLink(BaseModel):
    # Optional: when omitted, the backend creates a new investigation case
    # directly from the incident. When supplied, the incident is linked to
    # an existing case instead.
    case_id: Optional[int] = None


class DetectionSummary(BaseModel):
    active_incidents: int
    critical_incidents: int
    high_incidents: int
    incidents_last_24h: int
    enabled_rules: int
    sensitive_assets: int
