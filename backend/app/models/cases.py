from datetime import datetime
from typing import Any, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, JSON, String, Text, func
from sqlalchemy.dialects.mysql import BIGINT
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


class InvestigationCase(Base):
    __tablename__ = "investigation_cases"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    case_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    case_number: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="OPEN")
    priority: Mapped[str] = mapped_column(String(20), nullable=False, default="MEDIUM")
    created_by: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("users.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    assigned_to: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("users.id", ondelete="SET NULL", onupdate="CASCADE"))
    opened_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))

    creator = relationship("User", foreign_keys=[created_by], lazy="joined")
    assignee = relationship("User", foreign_keys=[assigned_to], lazy="joined")


class CaseEvent(Base):
    __tablename__ = "case_events"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("investigation_cases.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    event_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("security_events.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    added_by: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("users.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    relevance: Mapped[str] = mapped_column(String(20), nullable=False, default="MEDIUM")
    notes: Mapped[Optional[str]] = mapped_column(Text)
    added_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))

    event = relationship("SecurityEvent", lazy="joined")
    added_by_user = relationship("User", foreign_keys=[added_by], lazy="joined")


class CaseNote(Base):
    __tablename__ = "case_notes"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("investigation_cases.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    user_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("users.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    note_type: Mapped[str] = mapped_column(String(30), nullable=False, default="GENERAL")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    is_pinned: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))

    user = relationship("User", foreign_keys=[user_id], lazy="joined")


class ChainOfCustody(Base):
    __tablename__ = "chain_of_custody"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    case_id: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("investigation_cases.id", ondelete="RESTRICT", onupdate="CASCADE"))
    event_id: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("security_events.id", ondelete="RESTRICT", onupdate="CASCADE"))
    export_id: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True), ForeignKey("evidence_exports.id", ondelete="RESTRICT", onupdate="CASCADE"))
    action_type: Mapped[str] = mapped_column(String(30), nullable=False)
    performed_by: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("users.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    action_timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    reason: Mapped[Optional[str]] = mapped_column(String(1000))
    details: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    evidence_hash: Mapped[Optional[str]] = mapped_column(String(64))
    previous_record_hash: Mapped[Optional[str]] = mapped_column(String(64))
    record_hash: Mapped[Optional[str]] = mapped_column(String(64))


class EvidenceExport(Base):
    __tablename__ = "evidence_exports"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    export_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    case_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("investigation_cases.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    created_by: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("users.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    export_format: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="PENDING")
    file_name: Mapped[Optional[str]] = mapped_column(String(255))
    storage_reference: Mapped[Optional[str]] = mapped_column(String(1000))
    package_hash: Mapped[Optional[str]] = mapped_column(String(64))
    hash_algorithm: Mapped[str] = mapped_column(String(32), nullable=False, default="SHA-256")
    event_count: Mapped[int] = mapped_column(BIGINT(unsigned=True), nullable=False, default=0)
    requested_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    metadata_json: Mapped[Optional[dict[str, Any]]] = mapped_column("metadata", JSON)
