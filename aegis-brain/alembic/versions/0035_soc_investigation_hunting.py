"""SOC entity queries, alert investigation and hunting workspace tables

Revision ID: 0035
Revises: 0034
Create Date: 2026-12-30
"""
from alembic import op
import sqlalchemy as sa


revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "soc_saved_queries",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("is_shared", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "name", name="uq_soc_saved_queries_user_name"),
    )
    op.create_index("ix_soc_saved_queries_user_id", "soc_saved_queries", ["user_id"])
    op.create_index("ix_soc_saved_queries_kind", "soc_saved_queries", ["kind"])

    op.create_table(
        "soc_hunting_cases",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("alert_id", sa.Integer(), sa.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_soc_hunting_cases_status", "soc_hunting_cases", ["status"])
    op.create_index("ix_soc_hunting_cases_alert_id", "soc_hunting_cases", ["alert_id"])
    op.create_index("ix_soc_hunting_cases_incident_id", "soc_hunting_cases", ["incident_id"])

    op.create_table(
        "soc_hunting_hypotheses",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("case_id", sa.Integer(), sa.ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("case_id", "version", name="uq_soc_hunting_hypothesis_case_version"),
    )
    op.create_index("ix_soc_hunting_hypotheses_case_id", "soc_hunting_hypotheses", ["case_id"])

    op.create_table(
        "soc_hunting_questions",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("case_id", sa.Integer(), sa.ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("answer", sa.Text(), nullable=True),
        sa.Column("linked_entity_type", sa.String(length=16), nullable=True),
        sa.Column("linked_entity_value", sa.String(length=512), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_soc_hunting_questions_case_id", "soc_hunting_questions", ["case_id"])
    op.create_index("ix_soc_hunting_questions_status", "soc_hunting_questions", ["status"])

    op.create_table(
        "soc_hunting_runs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("case_id", sa.Integer(), sa.ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("hypothesis_version_id", sa.Integer(), sa.ForeignKey("soc_hunting_hypotheses.id", ondelete="SET NULL"), nullable=True),
        sa.Column("saved_query_id", sa.Integer(), sa.ForeignKey("soc_saved_queries.id", ondelete="SET NULL"), nullable=True),
        sa.Column("query_type", sa.String(length=32), nullable=False),
        sa.Column("query", sa.JSON(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("result_refs", sa.JSON(), nullable=False),
        sa.Column("result_hash", sa.String(length=64), nullable=False),
        sa.Column("result_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("refs_truncated", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_soc_hunting_runs_case_id", "soc_hunting_runs", ["case_id"])
    op.create_index("ix_soc_hunting_runs_hypothesis_version_id", "soc_hunting_runs", ["hypothesis_version_id"])

    op.create_table(
        "soc_hunting_evidence",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("case_id", sa.Integer(), sa.ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run_id", sa.Integer(), sa.ForeignKey("soc_hunting_runs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("hypothesis_version_id", sa.Integer(), sa.ForeignKey("soc_hunting_hypotheses.id", ondelete="SET NULL"), nullable=True),
        sa.Column("alert_id", sa.Integer(), sa.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("store", sa.String(length=16), nullable=True),
        sa.Column("event_ref", sa.String(length=128), nullable=True),
        sa.Column("entity_type", sa.String(length=16), nullable=True),
        sa.Column("entity_value", sa.String(length=512), nullable=True),
        sa.Column("label", sa.String(length=128), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_soc_hunting_evidence_case_id", "soc_hunting_evidence", ["case_id"])
    op.create_index("ix_soc_hunting_evidence_alert_id", "soc_hunting_evidence", ["alert_id"])

    op.create_table(
        "soc_detection_proposals",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("case_id", sa.Integer(), sa.ForeignKey("soc_hunting_cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("hypothesis_version_id", sa.Integer(), sa.ForeignKey("soc_hunting_hypotheses.id", ondelete="SET NULL"), nullable=True),
        sa.Column("alert_id", sa.Integer(), sa.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=20), nullable=False, server_default="MEDIUM"),
        sa.Column("target_field", sa.String(length=64), nullable=False),
        sa.Column("pattern", sa.Text(), nullable=True),
        sa.Column("conditions", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="draft"),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_soc_detection_proposals_case_id", "soc_detection_proposals", ["case_id"])
    op.create_index("ix_soc_detection_proposals_status", "soc_detection_proposals", ["status"])


def downgrade() -> None:
    op.drop_index("ix_soc_detection_proposals_status", table_name="soc_detection_proposals")
    op.drop_index("ix_soc_detection_proposals_case_id", table_name="soc_detection_proposals")
    op.drop_table("soc_detection_proposals")
    op.drop_index("ix_soc_hunting_evidence_alert_id", table_name="soc_hunting_evidence")
    op.drop_index("ix_soc_hunting_evidence_case_id", table_name="soc_hunting_evidence")
    op.drop_table("soc_hunting_evidence")
    op.drop_index("ix_soc_hunting_runs_hypothesis_version_id", table_name="soc_hunting_runs")
    op.drop_index("ix_soc_hunting_runs_case_id", table_name="soc_hunting_runs")
    op.drop_table("soc_hunting_runs")
    op.drop_index("ix_soc_hunting_questions_status", table_name="soc_hunting_questions")
    op.drop_index("ix_soc_hunting_questions_case_id", table_name="soc_hunting_questions")
    op.drop_table("soc_hunting_questions")
    op.drop_index("ix_soc_hunting_hypotheses_case_id", table_name="soc_hunting_hypotheses")
    op.drop_table("soc_hunting_hypotheses")
    op.drop_index("ix_soc_hunting_cases_incident_id", table_name="soc_hunting_cases")
    op.drop_index("ix_soc_hunting_cases_alert_id", table_name="soc_hunting_cases")
    op.drop_index("ix_soc_hunting_cases_status", table_name="soc_hunting_cases")
    op.drop_table("soc_hunting_cases")
    op.drop_index("ix_soc_saved_queries_kind", table_name="soc_saved_queries")
    op.drop_index("ix_soc_saved_queries_user_id", table_name="soc_saved_queries")
    op.drop_table("soc_saved_queries")
