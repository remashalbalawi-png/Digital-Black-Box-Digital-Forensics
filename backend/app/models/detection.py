from datetime import datetime
from typing import Any, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, JSON, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.mysql import BIGINT, SMALLINT
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


class SensitiveAsset(Base):
    __tablename__ = "sensitive_assets"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    match_type: Mapped[str] = mapped_column(String(30), nullable=False, default="PATH_PREFIX")
    pattern: Mapped[str] = mapped_column(String(1000), nullable=False)
    risk_score: Mapped[int] = mapped_column(SMALLINT(unsigned=True), nullable=False, default=30)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="HIGH")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    description: Mapped[Optional[str]] = mapped_column(String(1000))
    created_by: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("users.id", ondelete="SET NULL", onupdate="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(1000))
    rule_type: Mapped[str] = mapped_column(String(50), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="MEDIUM")
    risk_score: Mapped[int] = mapped_column(SMALLINT(unsigned=True), nullable=False, default=20)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))


class BehaviorBaseline(Base):
    __tablename__ = "behavior_baselines"
    __table_args__ = (UniqueConstraint("subject_type", "subject_key", name="uq_behavior_baseline_subject"),)

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    subject_type: Mapped[str] = mapped_column(String(30), nullable=False, default="USER")
    subject_key: Mapped[str] = mapped_column(String(255), nullable=False)
    sample_count: Mapped[int] = mapped_column(BIGINT(unsigned=True), nullable=False, default=0)
    known_hosts: Mapped[Optional[list[str]]] = mapped_column(JSON)
    known_networks: Mapped[Optional[list[str]]] = mapped_column(JSON)
    usual_start_hour: Mapped[Optional[int]] = mapped_column(SMALLINT(unsigned=True))
    usual_end_hour: Mapped[Optional[int]] = mapped_column(SMALLINT(unsigned=True))
    calculated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    metadata_json: Mapped[Optional[dict[str, Any]]] = mapped_column("metadata", JSON)


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    incident_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    incident_number: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="OPEN")
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="MEDIUM")
    risk_score: Mapped[int] = mapped_column(SMALLINT(unsigned=True), nullable=False, default=0)
    username: Mapped[Optional[str]] = mapped_column(String(255))
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    source_id: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("log_sources.id", ondelete="SET NULL", onupdate="CASCADE"))
    collector_id: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("collectors.id", ondelete="SET NULL", onupdate="CASCADE"))
    case_id: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("investigation_cases.id", ondelete="SET NULL", onupdate="CASCADE"))
    detection_key: Mapped[Optional[str]] = mapped_column(String(500), index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    __table_args__ = (UniqueConstraint("incident_id", "event_id", name="uq_incident_event"),)

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("security_incidents.id", ondelete="CASCADE", onupdate="CASCADE"), nullable=False)
    event_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("security_events.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    contribution_score: Mapped[int] = mapped_column(SMALLINT(unsigned=True), nullable=False, default=0)
    reason: Mapped[Optional[str]] = mapped_column(String(1000))
    linked_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    event = relationship("SecurityEvent", lazy="joined")


class IncidentRuleHit(Base):
    __tablename__ = "incident_rule_hits"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("security_incidents.id", ondelete="CASCADE", onupdate="CASCADE"), nullable=False)
    rule_code: Mapped[str] = mapped_column(String(100), nullable=False)
    event_id: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("security_events.id", ondelete="SET NULL", onupdate="CASCADE"))
    score: Mapped[int] = mapped_column(SMALLINT(unsigned=True), nullable=False, default=0)
    details: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
