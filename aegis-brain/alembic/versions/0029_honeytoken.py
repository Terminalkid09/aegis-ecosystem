"""Add WS-H honeytoken registry and incident/proposal tables.

One migration per change (C4); reversible by dropping both tables.
Down revision is WS-N 0028: WS-H containment calls the WS-N provider.
"""
from alembic import op
import sqlalchemy as sa

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "honeytoken_files",
        sa.Column("canary_id", sa.String(length=64), primary_key=True, nullable=False),
        sa.Column("agent_id", sa.String(length=64), nullable=False),
        sa.Column("path", sa.String(length=1024), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("decoy_username", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False, server_default="active"),
        sa.Column("mechanism", sa.String(length=32), nullable=False, server_default="none"),
        sa.UniqueConstraint("agent_id", "path", name="uq_honeytoken_agent_path"),
    )
    op.create_index("ix_honeytoken_files_agent_id", "honeytoken_files", ["agent_id"])
    op.create_table(
        "honeytoken_incidents",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("canary_id", sa.String(length=64), nullable=False),
        sa.Column("agent_id", sa.String(length=64), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("scanner", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("decoy_path", sa.String(length=1024), nullable=False),
        sa.Column("access_mechanism", sa.String(length=32), nullable=False),
        sa.Column("access_process", sa.String(length=255), nullable=False),
        sa.Column("proposal", sa.JSON(), nullable=True),
        sa.Column("containment_status", sa.String(length=32), nullable=False, server_default="proposed"),
        sa.Column("containment_attempted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("policy_rule_id", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_honeytoken_incidents_canary_id", "honeytoken_incidents", ["canary_id"])
    op.create_index("ix_honeytoken_incidents_agent_id", "honeytoken_incidents", ["agent_id"])
    op.create_index("ix_honeytoken_incidents_alert_id", "honeytoken_incidents", ["alert_id"])
    op.create_index("ix_honeytoken_incidents_created_at", "honeytoken_incidents", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_honeytoken_incidents_created_at", table_name="honeytoken_incidents")
    op.drop_index("ix_honeytoken_incidents_alert_id", table_name="honeytoken_incidents")
    op.drop_index("ix_honeytoken_incidents_agent_id", table_name="honeytoken_incidents")
    op.drop_index("ix_honeytoken_incidents_canary_id", table_name="honeytoken_incidents")
    op.drop_table("honeytoken_incidents")
    op.drop_index("ix_honeytoken_files_agent_id", table_name="honeytoken_files")
    op.drop_table("honeytoken_files")
