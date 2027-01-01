"""Alert dedup aggregation fields

Revision ID: 0040
Revises: 0039
Create Date: 2027-01-01
"""
from alembic import op
import sqlalchemy as sa


revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("dedup_key", sa.String(length=128), nullable=True))
    op.add_column(
        "alerts",
        sa.Column("seen_count", sa.Integer(), nullable=False, server_default="1"),
    )
    op.add_column("alerts", sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_alerts_dedup_key", "alerts", ["dedup_key"])
    op.execute(
        "UPDATE alerts SET first_seen = timestamp, last_seen = timestamp "
        "WHERE first_seen IS NULL OR last_seen IS NULL"
    )


def downgrade() -> None:
    op.drop_index("ix_alerts_dedup_key", table_name="alerts")
    op.drop_column("alerts", "last_seen")
    op.drop_column("alerts", "first_seen")
    op.drop_column("alerts", "seen_count")
    op.drop_column("alerts", "dedup_key")
