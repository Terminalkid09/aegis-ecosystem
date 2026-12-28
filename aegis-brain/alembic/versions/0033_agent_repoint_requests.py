"""agent re-point requests (signed REPOINT_BRAIN workflow)

Revision ID: 0033
Revises: 0032
Create Date: 2026-12-21
"""
from alembic import op
import sqlalchemy as sa


revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agent_repoint_requests",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("agent_id", sa.String(length=36), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("current_brain_url", sa.String(length=512), nullable=False),
        sa.Column("new_brain_url", sa.String(length=512), nullable=False),
        sa.Column("new_manifest_pubkey", sa.String(length=128), nullable=True),
        sa.Column("reason", sa.String(length=500), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="pending"),
        sa.Column("requested_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("requested_by_username", sa.String(length=150), nullable=True),
        sa.Column("approved_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("approved_by_username", sa.String(length=150), nullable=True),
        sa.Column("nonce", sa.String(length=64), nullable=True),
        sa.Column("signed_payload", sa.Text(), nullable=True),
        sa.Column("signature", sa.String(length=128), nullable=True),
        sa.Column("ack_details", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("command_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("queued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("acked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_agent_repoint_requests_agent_id", "agent_repoint_requests", ["agent_id"])
    op.create_index("ix_agent_repoint_requests_status", "agent_repoint_requests", ["status"])


def downgrade() -> None:
    op.drop_index("ix_agent_repoint_requests_status", table_name="agent_repoint_requests")
    op.drop_index("ix_agent_repoint_requests_agent_id", table_name="agent_repoint_requests")
    op.drop_table("agent_repoint_requests")
