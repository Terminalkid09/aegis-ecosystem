"""SOC detection proposal lifecycle transitions and backtest reports

Revision ID: 0037
Revises: 0036
Create Date: 2026-12-31
"""
from alembic import op
import sqlalchemy as sa


revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "soc_detection_proposal_transitions",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "proposal_id", sa.Integer(),
            sa.ForeignKey("soc_detection_proposals.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("from_status", sa.String(length=24), nullable=False),
        sa.Column("to_status", sa.String(length=24), nullable=False),
        sa.Column("actor_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("backtest_report", sa.JSON(), nullable=True),
        sa.Column("rule_diff", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index(
        "ix_soc_detection_proposal_transitions_proposal_id",
        "soc_detection_proposal_transitions", ["proposal_id"],
    )
    op.create_index(
        "ix_soc_detection_proposal_transitions_to_status",
        "soc_detection_proposal_transitions", ["to_status"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_soc_detection_proposal_transitions_to_status",
        table_name="soc_detection_proposal_transitions",
    )
    op.drop_index(
        "ix_soc_detection_proposal_transitions_proposal_id",
        table_name="soc_detection_proposal_transitions",
    )
    op.drop_table("soc_detection_proposal_transitions")
