"""sensor runner telemetry (K3).

Stores the latest per-sensor snapshot reported by the honeypot runner so the
API and console can show listener state/reason, ingest success/drops, latency
and last error.  One row per (node_id, sensor).

Revision ID: 0009
Revises: 0008
"""
import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sensor_telemetry",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("node_id", sa.String(length=64), nullable=False, server_default="local"),
        sa.Column("sensor", sa.String(length=16), nullable=False),
        sa.Column("profile", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("version", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("listener_up", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("listener_reason", sa.String(length=200), nullable=True),
        sa.Column("connections", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("events_ingested", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("events_dropped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_ingest_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=200), nullable=True),
        sa.Column("ingest_latency_seconds", sa.Float(), nullable=False, server_default="0"),
        sa.Column("max_ingest_latency_seconds", sa.Float(), nullable=False, server_default="0"),
        sa.Column("reported_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("node_id", "sensor", name="uq_sensor_telemetry_node_sensor"),
    )
    op.create_index("ix_sensor_telemetry_node_id", "sensor_telemetry", ["node_id"])
    op.create_index("ix_sensor_telemetry_sensor", "sensor_telemetry", ["sensor"])
    op.create_index("ix_sensor_telemetry_reported_at", "sensor_telemetry", ["reported_at"])


def downgrade() -> None:
    op.drop_index("ix_sensor_telemetry_reported_at", table_name="sensor_telemetry")
    op.drop_index("ix_sensor_telemetry_sensor", table_name="sensor_telemetry")
    op.drop_index("ix_sensor_telemetry_node_id", table_name="sensor_telemetry")
    op.drop_table("sensor_telemetry")
