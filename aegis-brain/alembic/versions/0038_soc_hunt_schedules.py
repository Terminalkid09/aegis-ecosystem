"""SOC scheduled hunts and change-detection run ledger

Revision ID: 0038
Revises: 0037
Create Date: 2026-12-31
"""
from alembic import op
import sqlalchemy as sa


revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "soc_hunt_schedules",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "case_id", sa.Integer(),
            sa.ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "saved_query_id", sa.Integer(),
            sa.ForeignKey("soc_saved_queries.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("name", sa.String(length=128), nullable=True),
        sa.Column("interval_seconds", sa.Integer(), nullable=False, server_default="3600"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_result_hash", sa.String(length=64), nullable=True),
        sa.Column("last_result_count", sa.Integer(), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_soc_hunt_schedules_case_id", "soc_hunt_schedules", ["case_id"])
    op.create_index("ix_soc_hunt_schedules_saved_query_id", "soc_hunt_schedules", ["saved_query_id"])
    op.create_index("ix_soc_hunt_schedules_enabled", "soc_hunt_schedules", ["enabled"])
    op.create_index("ix_soc_hunt_schedules_next_run_at", "soc_hunt_schedules", ["next_run_at"])

    op.create_table(
        "soc_hunt_schedule_runs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "schedule_id", sa.Integer(),
            sa.ForeignKey("soc_hunt_schedules.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "run_id", sa.Integer(),
            sa.ForeignKey("soc_hunting_runs.id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column(
            "saved_query_id", sa.Integer(),
            sa.ForeignKey("soc_saved_queries.id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column("result_hash", sa.String(length=64), nullable=True),
        sa.Column("result_count", sa.Integer(), nullable=True),
        sa.Column("previous_hash", sa.String(length=64), nullable=True),
        sa.Column("previous_count", sa.Integer(), nullable=True),
        sa.Column("outcome", sa.String(length=24), nullable=False),
        sa.Column("change_detected", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "evidence_id", sa.Integer(),
            sa.ForeignKey("soc_hunting_evidence.id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column("error", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index(
        "ix_soc_hunt_schedule_runs_schedule_id", "soc_hunt_schedule_runs", ["schedule_id"])
    op.create_index("ix_soc_hunt_schedule_runs_run_id", "soc_hunt_schedule_runs", ["run_id"])


def downgrade() -> None:
    op.drop_index("ix_soc_hunt_schedule_runs_run_id", table_name="soc_hunt_schedule_runs")
    op.drop_index("ix_soc_hunt_schedule_runs_schedule_id", table_name="soc_hunt_schedule_runs")
    op.drop_table("soc_hunt_schedule_runs")
    op.drop_index("ix_soc_hunt_schedules_next_run_at", table_name="soc_hunt_schedules")
    op.drop_index("ix_soc_hunt_schedules_enabled", table_name="soc_hunt_schedules")
    op.drop_index("ix_soc_hunt_schedules_saved_query_id", table_name="soc_hunt_schedules")
    op.drop_index("ix_soc_hunt_schedules_case_id", table_name="soc_hunt_schedules")
    op.drop_table("soc_hunt_schedules")
