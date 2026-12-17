"""Add WS-N network policy tables (rules, device status, transitions, captures).

One migration per change (C4); reversible by dropping the four tables.
"""
from alembic import op
import sqlalchemy as sa

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "policy_rules",
        sa.Column("id", sa.String(length=64), primary_key=True, nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("selector", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("match", sa.JSON(), nullable=True),
        sa.Column("ttl_s", sa.Integer(), nullable=False),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("incident_id", sa.String(length=64), nullable=True),
        sa.Column("ticket_ref", sa.String(length=255), nullable=True),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=True),
        sa.Column("target", sa.String(length=255), nullable=True),
        sa.Column("force_shared_ip", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("nonce", sa.String(length=64), nullable=False),
        sa.Column("approved_by", sa.String(length=255), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rollback_token", sa.String(length=128), nullable=True),
        sa.Column("pending_target_state", sa.String(length=32), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
    )
    op.create_index("ix_policy_rules_state", "policy_rules", ["state"])
    op.create_index("ix_policy_rules_expires_at", "policy_rules", ["expires_at"])

    op.create_table(
        "policy_rule_devices",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("rule_id", sa.String(length=64), sa.ForeignKey("policy_rules.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("applied_ruleset_hash", sa.String(length=128), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("command", sa.String(length=32), nullable=True),
        sa.Column("nonce", sa.String(length=64), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_id", "device_id", name="uq_policy_device"),
    )
    op.create_index("ix_policy_rule_devices_rule_id", "policy_rule_devices", ["rule_id"])
    op.create_index("ix_policy_rule_devices_device_id", "policy_rule_devices", ["device_id"])

    op.create_table(
        "policy_transitions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("rule_id", sa.String(length=64), sa.ForeignKey("policy_rules.id", ondelete="CASCADE"), nullable=False),
        sa.Column("from_state", sa.String(length=32), nullable=True),
        sa.Column("to_state", sa.String(length=32), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("provider_response", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_policy_transitions_rule_id", "policy_transitions", ["rule_id"])

    op.create_table(
        "policy_capture_sessions",
        sa.Column("id", sa.String(length=64), primary_key=True, nullable=False),
        sa.Column("agent_id", sa.String(length=64), nullable=False),
        sa.Column("iface", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("duration_s", sa.Integer(), nullable=False),
        sa.Column("max_bytes", sa.BigInteger(), nullable=False),
        sa.Column("max_packets", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("file_sha256", sa.String(length=64), nullable=True),
        sa.Column("file_bytes", sa.BigInteger(), nullable=True),
        sa.Column("file_path", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_policy_capture_sessions_agent_id", "policy_capture_sessions", ["agent_id"])


def downgrade() -> None:
    op.drop_index("ix_policy_capture_sessions_agent_id", table_name="policy_capture_sessions")
    op.drop_table("policy_capture_sessions")
    op.drop_index("ix_policy_transitions_rule_id", table_name="policy_transitions")
    op.drop_table("policy_transitions")
    op.drop_index("ix_policy_rule_devices_device_id", table_name="policy_rule_devices")
    op.drop_index("ix_policy_rule_devices_rule_id", table_name="policy_rule_devices")
    op.drop_table("policy_rule_devices")
    op.drop_index("ix_policy_rules_expires_at", table_name="policy_rules")
    op.drop_index("ix_policy_rules_state", table_name="policy_rules")
    op.drop_table("policy_rules")
