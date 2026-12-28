"""per-action playbook autonomy level (default: recommended)

Revision ID: 0034
Revises: 0033
Create Date: 2026-12-25
"""
from alembic import op
import sqlalchemy as sa


revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "playbook_actions",
        sa.Column(
            "autonomy",
            sa.String(length=20),
            nullable=False,
            server_default="recommended",
        ),
    )


def downgrade() -> None:
    op.drop_column("playbook_actions", "autonomy")
