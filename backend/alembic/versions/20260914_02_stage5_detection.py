"""stage 5 correlation, detection, baselines and incidents

Revision ID: 20260914_02
Revises: 20260911_01
Create Date: 2026-09-14
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

revision: str = "20260914_02"
down_revision: Union[str, None] = "20260911_01"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "sensitive_assets",
        sa.Column("id", mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("match_type", sa.String(30), nullable=False, server_default="PATH_PREFIX"),
        sa.Column("pattern", sa.String(1000), nullable=False),
        sa.Column("risk_score", mysql.SMALLINT(unsigned=True), nullable=False, server_default="30"),
        sa.Column("severity", sa.String(20), nullable=False, server_default="HIGH"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("description", sa.String(1000), nullable=True),
        sa.Column("created_by", mysql.BIGINT(unsigned=True), sa.ForeignKey("users.id", ondelete="SET NULL", onupdate="CASCADE"), nullable=True),
        sa.Column("created_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
        sa.Column("updated_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
    )
    op.create_index("idx_sensitive_assets_active", "sensitive_assets", ["is_active"])

    op.create_table(
        "detection_rules",
        sa.Column("id", mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True),
        sa.Column("code", sa.String(100), nullable=False, unique=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("description", sa.String(1000), nullable=True),
        sa.Column("rule_type", sa.String(50), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False, server_default="MEDIUM"),
        sa.Column("risk_score", mysql.SMALLINT(unsigned=True), nullable=False, server_default="20"),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("config", sa.JSON(), nullable=True),
        sa.Column("created_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
        sa.Column("updated_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
    )

    op.create_table(
        "behavior_baselines",
        sa.Column("id", mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True),
        sa.Column("subject_type", sa.String(30), nullable=False, server_default="USER"),
        sa.Column("subject_key", sa.String(255), nullable=False),
        sa.Column("sample_count", mysql.BIGINT(unsigned=True), nullable=False, server_default="0"),
        sa.Column("known_hosts", sa.JSON(), nullable=True),
        sa.Column("known_networks", sa.JSON(), nullable=True),
        sa.Column("usual_start_hour", mysql.SMALLINT(unsigned=True), nullable=True),
        sa.Column("usual_end_hour", mysql.SMALLINT(unsigned=True), nullable=True),
        sa.Column("calculated_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
        sa.Column("metadata", sa.JSON(), nullable=True),
        sa.UniqueConstraint("subject_type", "subject_key", name="uq_behavior_baseline_subject"),
    )

    op.create_table(
        "security_incidents",
        sa.Column("id", mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True),
        sa.Column("incident_uuid", sa.String(36), nullable=False, unique=True),
        sa.Column("incident_number", sa.String(50), nullable=False, unique=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("status", sa.String(30), nullable=False, server_default="OPEN"),
        sa.Column("severity", sa.String(20), nullable=False, server_default="MEDIUM"),
        sa.Column("risk_score", mysql.SMALLINT(unsigned=True), nullable=False, server_default="0"),
        sa.Column("username", sa.String(255), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("source_id", mysql.BIGINT(unsigned=True), sa.ForeignKey("log_sources.id", ondelete="SET NULL", onupdate="CASCADE"), nullable=True),
        sa.Column("collector_id", mysql.BIGINT(unsigned=True), sa.ForeignKey("collectors.id", ondelete="SET NULL", onupdate="CASCADE"), nullable=True),
        sa.Column("case_id", mysql.BIGINT(unsigned=True), sa.ForeignKey("investigation_cases.id", ondelete="SET NULL", onupdate="CASCADE"), nullable=True),
        sa.Column("detection_key", sa.String(500), nullable=True),
        sa.Column("first_seen_at", mysql.DATETIME(fsp=6), nullable=False),
        sa.Column("last_seen_at", mysql.DATETIME(fsp=6), nullable=False),
        sa.Column("created_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
        sa.Column("updated_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
    )
    op.create_index("idx_security_incidents_detection_key", "security_incidents", ["detection_key"])
    op.create_index("idx_security_incidents_status_severity", "security_incidents", ["status", "severity"])
    op.create_index("idx_security_incidents_last_seen", "security_incidents", ["last_seen_at"])

    op.create_table(
        "incident_events",
        sa.Column("id", mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True),
        sa.Column("incident_id", mysql.BIGINT(unsigned=True), sa.ForeignKey("security_incidents.id", ondelete="CASCADE", onupdate="CASCADE"), nullable=False),
        sa.Column("event_id", mysql.BIGINT(unsigned=True), sa.ForeignKey("security_events.id", ondelete="RESTRICT", onupdate="CASCADE"), nullable=False),
        sa.Column("contribution_score", mysql.SMALLINT(unsigned=True), nullable=False, server_default="0"),
        sa.Column("reason", sa.String(1000), nullable=True),
        sa.Column("linked_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
        sa.UniqueConstraint("incident_id", "event_id", name="uq_incident_event"),
    )
    op.create_index("idx_incident_events_event", "incident_events", ["event_id"])

    op.create_table(
        "incident_rule_hits",
        sa.Column("id", mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True),
        sa.Column("incident_id", mysql.BIGINT(unsigned=True), sa.ForeignKey("security_incidents.id", ondelete="CASCADE", onupdate="CASCADE"), nullable=False),
        sa.Column("rule_code", sa.String(100), nullable=False),
        sa.Column("event_id", mysql.BIGINT(unsigned=True), sa.ForeignKey("security_events.id", ondelete="SET NULL", onupdate="CASCADE"), nullable=True),
        sa.Column("score", mysql.SMALLINT(unsigned=True), nullable=False, server_default="0"),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("created_at", mysql.DATETIME(fsp=6), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP(6)")),
    )
    op.create_index("idx_incident_rule_hits_incident", "incident_rule_hits", ["incident_id"])

    op.execute("INSERT IGNORE INTO permissions (code,name,description) VALUES ('detections.view','View Detections','View security incidents, detection rules and behavior baselines.'),('detections.manage','Manage Detections','Manage sensitive assets, detection rules and incident status.')")
    op.execute("INSERT IGNORE INTO role_permissions (role_id,permission_id) SELECT r.id,p.id FROM roles r CROSS JOIN permissions p WHERE r.code='ADMIN' AND p.code IN ('detections.view','detections.manage')")
    op.execute("INSERT IGNORE INTO role_permissions (role_id,permission_id) SELECT r.id,p.id FROM roles r JOIN permissions p ON p.code IN ('detections.view','detections.manage') WHERE r.code IN ('SOC_ANALYST','DFIR_INVESTIGATOR')")
    op.execute("INSERT IGNORE INTO role_permissions (role_id,permission_id) SELECT r.id,p.id FROM roles r JOIN permissions p ON p.code='detections.view' WHERE r.code IN ('AUDITOR','READ_ONLY')")


def downgrade() -> None:
    op.execute("DELETE rp FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id WHERE p.code IN ('detections.view','detections.manage')")
    op.execute("DELETE FROM permissions WHERE code IN ('detections.view','detections.manage')")
    op.drop_table("incident_rule_hits")
    op.drop_table("incident_events")
    op.drop_table("security_incidents")
    op.drop_table("behavior_baselines")
    op.drop_table("detection_rules")
    op.drop_table("sensitive_assets")
