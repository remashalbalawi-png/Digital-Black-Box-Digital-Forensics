from datetime import datetime
from decimal import Decimal
from typing import Any, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, JSON, Numeric, String, Text, func
from sqlalchemy.dialects.mysql import BIGINT, INTEGER, MEDIUMTEXT, SMALLINT
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


class Collector(Base):
    __tablename__ = "collectors"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    collector_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    collector_type: Mapped[str] = mapped_column(String(20), nullable=False)
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    version: Mapped[Optional[str]] = mapped_column(String(50))
    description: Mapped[Optional[str]] = mapped_column(String(1000))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="UNKNOWN")
    authentication_identity: Mapped[Optional[str]] = mapped_column(String(255))
    certificate_fingerprint: Mapped[Optional[str]] = mapped_column(String(128))
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    metadata_json: Mapped[Optional[dict[str, Any]]] = mapped_column("metadata", JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))

    source_links: Mapped[list["CollectorSource"]] = relationship(back_populates="collector", lazy="selectin")


class LogSource(Base):
    __tablename__ = "log_sources"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    source_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(30), nullable=False)
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    operating_system: Mapped[Optional[str]] = mapped_column(String(150))
    environment: Mapped[Optional[str]] = mapped_column(String(100))
    description: Mapped[Optional[str]] = mapped_column(String(1000))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_event_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    metadata_json: Mapped[Optional[dict[str, Any]]] = mapped_column("metadata", JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))

    collector_links: Mapped[list["CollectorSource"]] = relationship(back_populates="source", lazy="selectin")
    streams: Mapped[list["IntegrityStream"]] = relationship(back_populates="source", lazy="selectin")


class CollectorSource(Base):
    __tablename__ = "collector_sources"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    collector_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("collectors.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    source_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("log_sources.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    is_primary: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))

    collector: Mapped[Collector] = relationship(back_populates="source_links", lazy="joined")
    source: Mapped[LogSource] = relationship(back_populates="collector_links", lazy="joined")


class IntegrityStream(Base):
    __tablename__ = "integrity_streams"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    stream_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    source_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("log_sources.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    stream_key: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    hash_algorithm: Mapped[str] = mapped_column(String(32), nullable=False, default="SHA-256")
    current_sequence: Mapped[int] = mapped_column(BIGINT(unsigned=True), nullable=False, default=0)
    last_chain_hash: Mapped[Optional[str]] = mapped_column(String(64))
    last_checkpoint_hash: Mapped[Optional[str]] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="ACTIVE")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6), server_onupdate=func.current_timestamp(6))

    source: Mapped[LogSource] = relationship(back_populates="streams", lazy="joined")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    event_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    source_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("log_sources.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    collector_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("collectors.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    stream_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("integrity_streams.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    category: Mapped[Optional[str]] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="INFO")
    severity_score: Mapped[Optional[int]] = mapped_column(SMALLINT(unsigned=True))
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    username: Mapped[Optional[str]] = mapped_column(String(255))
    source_ip: Mapped[Optional[str]] = mapped_column(String(45))
    source_port: Mapped[Optional[int]] = mapped_column(SMALLINT(unsigned=True))
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45))
    destination_port: Mapped[Optional[int]] = mapped_column(SMALLINT(unsigned=True))
    action: Mapped[Optional[str]] = mapped_column(String(100))
    process_name: Mapped[Optional[str]] = mapped_column(String(255))
    process_id: Mapped[Optional[int]] = mapped_column(BIGINT(unsigned=True))
    session_id: Mapped[Optional[str]] = mapped_column(String(255))
    original_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime)
    received_timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    raw_event: Mapped[str] = mapped_column(MEDIUMTEXT, nullable=False)
    normalized_data: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    parser_name: Mapped[Optional[str]] = mapped_column(String(100))
    parser_version: Mapped[Optional[str]] = mapped_column(String(50))
    ingestion_status: Mapped[str] = mapped_column(String(20), nullable=False, default="STORED")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))

    source: Mapped[LogSource] = relationship(lazy="joined")
    collector: Mapped[Collector] = relationship(lazy="joined")
    stream: Mapped[IntegrityStream] = relationship(lazy="joined")
    integrity: Mapped[Optional["EventIntegrity"]] = relationship(back_populates="event", uselist=False, lazy="joined")


class EventIntegrity(Base):
    __tablename__ = "event_integrity"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    event_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("security_events.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False, unique=True)
    stream_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("integrity_streams.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    sequence_number: Mapped[int] = mapped_column(BIGINT(unsigned=True), nullable=False)
    hash_algorithm: Mapped[str] = mapped_column(String(32), nullable=False, default="SHA-256")
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_hash: Mapped[Optional[str]] = mapped_column(String(64))
    chain_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(20), nullable=False, default="UNVERIFIED")
    last_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))

    event: Mapped[SecurityEvent] = relationship(back_populates="integrity", lazy="joined")
    stream: Mapped[IntegrityStream] = relationship(lazy="joined")


class IntegrityCheckpoint(Base):
    __tablename__ = "integrity_checkpoints"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    checkpoint_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    stream_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("integrity_streams.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    start_sequence: Mapped[int] = mapped_column(BIGINT(unsigned=True), nullable=False)
    end_sequence: Mapped[int] = mapped_column(BIGINT(unsigned=True), nullable=False)
    checkpoint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_checkpoint_hash: Mapped[Optional[str]] = mapped_column(String(64))
    signature: Mapped[Optional[str]] = mapped_column(Text)
    signature_algorithm: Mapped[Optional[str]] = mapped_column(String(50))
    signing_key_reference: Mapped[Optional[str]] = mapped_column(String(255))
    public_key_fingerprint: Mapped[Optional[str]] = mapped_column(String(128))
    verification_status: Mapped[str] = mapped_column(String(20), nullable=False, default="UNVERIFIED")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    anchored_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    anchor_reference: Mapped[Optional[str]] = mapped_column(String(500))
    metadata_json: Mapped[Optional[dict[str, Any]]] = mapped_column("metadata", JSON)

    stream: Mapped[IntegrityStream] = relationship(lazy="joined")


class CollectorHeartbeat(Base):
    __tablename__ = "collector_heartbeats"

    id: Mapped[int] = mapped_column(BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    collector_id: Mapped[int] = mapped_column(BIGINT(unsigned=True), ForeignKey("collectors.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False)
    heartbeat_time: Mapped[datetime] = mapped_column(DateTime, nullable=False, server_default=func.current_timestamp(6))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="ONLINE")
    events_per_minute: Mapped[Optional[int]] = mapped_column(INTEGER(unsigned=True))
    queue_size: Mapped[Optional[int]] = mapped_column(INTEGER(unsigned=True))
    cpu_usage: Mapped[Optional[Decimal]] = mapped_column(Numeric(5, 2))
    memory_usage: Mapped[Optional[Decimal]] = mapped_column(Numeric(5, 2))
    disk_usage: Mapped[Optional[Decimal]] = mapped_column(Numeric(5, 2))
    details: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)

    collector: Mapped[Collector] = relationship(lazy="joined")
