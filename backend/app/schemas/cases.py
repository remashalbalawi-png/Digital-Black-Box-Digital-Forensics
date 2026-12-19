from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class CaseCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: Optional[str] = Field(default=None, max_length=10000)
    priority: str = Field(default="MEDIUM", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    assigned_to: Optional[int] = Field(default=None, ge=1)


class CaseUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=255)
    description: Optional[str] = Field(default=None, max_length=10000)
    priority: Optional[str] = Field(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    status: Optional[str] = Field(default=None, pattern="^(OPEN|IN_PROGRESS|UNDER_REVIEW|CLOSED|ARCHIVED)$")
    assigned_to: Optional[int] = Field(default=None, ge=1)


class CaseSummary(BaseModel):
    id: int
    case_uuid: str
    case_number: str
    title: str
    description: Optional[str] = None
    status: str
    priority: str
    created_by: int
    created_by_username: str
    assigned_to: Optional[int] = None
    assigned_to_username: Optional[str] = None
    opened_at: datetime
    closed_at: Optional[datetime] = None
    event_count: int = 0
    note_count: int = 0
    updated_at: datetime


class CaseEventAdd(BaseModel):
    event_id: int = Field(ge=1)
    relevance: str = Field(default="MEDIUM", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    notes: Optional[str] = Field(default=None, max_length=5000)


class CaseEventOut(BaseModel):
    id: int
    event_id: int
    relevance: str
    notes: Optional[str] = None
    added_at: datetime
    added_by_username: str
    event_type: str
    category: Optional[str] = None
    severity: str
    hostname: Optional[str] = None
    username: Optional[str] = None
    activity_target: Optional[str] = None
    original_timestamp: Optional[datetime] = None
    received_timestamp: datetime
    verification_status: Optional[str] = None


class CaseNoteCreate(BaseModel):
    note_type: str = Field(default="GENERAL", pattern="^(GENERAL|FINDING|HYPOTHESIS|IOC|CONCLUSION)$")
    content: str = Field(min_length=1, max_length=20000)
    is_pinned: bool = False


class CaseNoteOut(BaseModel):
    id: int
    note_type: str
    content: str
    is_pinned: bool
    created_at: datetime
    updated_at: datetime
    username: str


class CustodyOut(BaseModel):
    id: int
    action_type: str
    performed_by: int
    performed_by_username: Optional[str] = None
    action_timestamp: datetime
    reason: Optional[str] = None
    event_id: Optional[int] = None
    evidence_hash: Optional[str] = None
    record_hash: Optional[str] = None


class CaseDetail(CaseSummary):
    events: list[CaseEventOut]
    notes: list[CaseNoteOut]
    custody: list[CustodyOut]


class CaseStats(BaseModel):
    total: int
    active: int
    critical: int
    linked_evidence: int


class CaseAssigneeOut(BaseModel):
    id: int
    username: str
    full_name: str


class CaseListResponse(BaseModel):
    items: list[CaseSummary]
    total: int
    page: int
    limit: int
