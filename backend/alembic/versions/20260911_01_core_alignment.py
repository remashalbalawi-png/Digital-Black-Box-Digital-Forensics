"""align collectors, sources, and integrity streams with core design

Revision ID: 20260911_01
Revises: None
Create Date: 2026-09-11
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
from sqlalchemy.dialects import mysql

revision: str = "20260911_01"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(table: str, column: str) -> bool:
    bind = op.get_bind()
    return any(item["name"] == column for item in inspect(bind).get_columns(table))


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = set(inspector.get_table_names())

    if "collectors" in tables:
        if not _has_column("collectors", "description"):
            op.add_column("collectors", sa.Column("description", sa.String(length=1000), nullable=True))

        # Preserve valid device/connector semantics. Legacy collector categories were
        # actually source categories, so they become CUSTOM connectors during upgrade.
        op.execute(
            "UPDATE collectors SET collector_type='CUSTOM' "
            "WHERE collector_type IN ('DATABASE','NETWORK','FIREWALL')"
        )
        op.alter_column(
            "collectors",
            "collector_type",
            existing_type=mysql.ENUM("WINDOWS", "SYSLOG", "API", "DATABASE", "NETWORK", "FIREWALL", "CUSTOM"),
            type_=sa.String(length=20),
            existing_nullable=False,
        )

    if "integrity_streams" in tables and _has_column("integrity_streams", "collector_id"):
        inspector = inspect(bind)
        for fk in inspector.get_foreign_keys("integrity_streams"):
            if fk.get("constrained_columns") == ["collector_id"] and fk.get("name"):
                op.drop_constraint(fk["name"], "integrity_streams", type_="foreignkey")
        inspector = inspect(bind)
        for index in inspector.get_indexes("integrity_streams"):
            if index.get("column_names") == ["collector_id"] and index.get("name"):
                op.drop_index(index["name"], table_name="integrity_streams")
        op.drop_column("integrity_streams", "collector_id")


def downgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = set(inspector.get_table_names())

    if "integrity_streams" in tables and not _has_column("integrity_streams", "collector_id"):
        op.add_column(
            "integrity_streams",
            sa.Column("collector_id", mysql.BIGINT(unsigned=True), nullable=True),
        )
        op.execute(
            "UPDATE integrity_streams st "
            "JOIN collector_sources cs ON cs.source_id=st.source_id AND cs.enabled=1 AND cs.is_primary=1 "
            "SET st.collector_id=cs.collector_id"
        )
        op.create_index("idx_integrity_streams_collector", "integrity_streams", ["collector_id"])
        op.create_foreign_key(
            "fk_integrity_streams_collector",
            "integrity_streams",
            "collectors",
            ["collector_id"],
            ["id"],
            ondelete="SET NULL",
            onupdate="CASCADE",
        )

    if "collectors" in tables:
        op.execute("UPDATE collectors SET collector_type='CUSTOM' WHERE collector_type='LINUX'")
        op.alter_column(
            "collectors",
            "collector_type",
            existing_type=sa.String(length=20),
            type_=mysql.ENUM("WINDOWS", "SYSLOG", "API", "DATABASE", "NETWORK", "FIREWALL", "CUSTOM"),
            existing_nullable=False,
        )
        if _has_column("collectors", "description"):
            op.drop_column("collectors", "description")
