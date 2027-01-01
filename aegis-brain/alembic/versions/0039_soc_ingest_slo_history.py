"""SOC ingest SLO configuration and health snapshot history

Revision ID: 0039
Revises: 0038
Create Date: 2026-12-31
"""
from alembic import op
import sqlalchemy as sa


revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "soc_ingest_slos",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "source_id", sa.Integer(),
            sa.ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("source_name", sa.String(length=128), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("stale_after_seconds", sa.Integer(), nullable=True),
        sa.Column("min_recent_events", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_invalid_ratio", sa.Float(), nullable=True),
        sa.Column("updated_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("source_id", name="uq_soc_ingest_slos_source_id"),
    )
    op.create_index("ix_soc_ingest_slos_source_id", "soc_ingest_slos", ["source_id"])
    op.create_index("ix_soc_ingest_slos_source_name", "soc_ingest_slos", ["source_name"])

    op.create_table(
        "soc_ingest_health_snapshots",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "source_id", sa.Integer(),
            sa.ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column("source_name", sa.String(length=128), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=24), nullable=False),
        sa.Column("age_seconds", sa.Integer(), nullable=True),
        sa.Column("lag_seconds", sa.Integer(), nullable=True),
        sa.Column("recent_events", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("events_total", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("events_invalid", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("events_dropped", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("invalid_ratio", sa.Float(), nullable=False, server_default="0"),
        sa.Column("slo_status", sa.String(length=24), nullable=False, server_default="not_configured"),
        sa.Column("compliant", sa.Boolean(), nullable=True),
        sa.Column("breaches", sa.JSON(), nullable=False),
        sa.Column("slo_config", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index(
        "ix_soc_ingest_health_snapshots_source_id", "soc_ingest_health_snapshots", ["source_id"])
    op.create_index(
        "ix_soc_ingest_health_snapshots_source_name",
        "soc_ingest_health_snapshots", ["source_name"],
    )
    op.create_index(
        "ix_soc_ingest_health_snapshots_captured_at",
        "soc_ingest_health_snapshots", ["captured_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_soc_ingest_health_snapshots_captured_at",
        table_name="soc_ingest_health_snapshots",
    )
    op.drop_index(
        "ix_soc_ingest_health_snapshots_source_name",
        table_name="soc_ingest_health_snapshots",
    )
    op.drop_index(
        "ix_soc_ingest_health_snapshots_source_id", table_name="soc_ingest_health_snapshots")
    op.drop_table("soc_ingest_health_snapshots")
    op.drop_index("ix_soc_ingest_slos_source_name", table_name="soc_ingest_slos")
    op.drop_index("ix_soc_ingest_slos_source_id", table_name="soc_ingest_slos")
    op.drop_table("soc_ingest_slos")
