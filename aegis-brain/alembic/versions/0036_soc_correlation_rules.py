"""SOC correlation rule definitions and deduplicated match ledger

Revision ID: 0036
Revises: 0035
Create Date: 2026-12-31
"""
from alembic import op
import sqlalchemy as sa


revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "soc_correlation_rules",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=20), nullable=False, server_default="MEDIUM"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("window_seconds", sa.Integer(), nullable=False, server_default="300"),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("stages", sa.JSON(), nullable=False),
        sa.Column("mitre_technique_id", sa.String(length=32), nullable=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("name", "version", name="uq_soc_correlation_rule_name_version"),
    )
    op.create_index("ix_soc_correlation_rules_name", "soc_correlation_rules", ["name"])
    op.create_index("ix_soc_correlation_rules_enabled", "soc_correlation_rules", ["enabled"])

    op.create_table(
        "soc_correlation_matches",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("rule_id", sa.Integer(), sa.ForeignKey("soc_correlation_rules.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("dedupe_key", sa.String(length=128), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("entity_value", sa.String(length=512), nullable=False),
        sa.Column("alert_id", sa.Integer(), sa.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("matched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_soc_correlation_matches_rule_id", "soc_correlation_matches", ["rule_id"])
    op.create_index("ix_soc_correlation_matches_dedupe_key", "soc_correlation_matches", ["dedupe_key"], unique=True)
    op.create_index("ix_soc_correlation_matches_alert_id", "soc_correlation_matches", ["alert_id"])


def downgrade() -> None:
    op.drop_index("ix_soc_correlation_matches_alert_id", table_name="soc_correlation_matches")
    op.drop_index("ix_soc_correlation_matches_dedupe_key", table_name="soc_correlation_matches")
    op.drop_index("ix_soc_correlation_matches_rule_id", table_name="soc_correlation_matches")
    op.drop_table("soc_correlation_matches")
    op.drop_index("ix_soc_correlation_rules_enabled", table_name="soc_correlation_rules")
    op.drop_index("ix_soc_correlation_rules_name", table_name="soc_correlation_rules")
    op.drop_table("soc_correlation_rules")
