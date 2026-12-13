"""Add flow_records: NETWORK_FLOW observations (WS-R producer, WS-NF collector).

Metadata only by contract (no content column exists or will exist on
this table). One migration per change (C4); reversible by drop.
"""
from alembic import op
import sqlalchemy as sa

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "flow_records",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("agent_id", sa.String(length=64), nullable=False),
        sa.Column("exporter", sa.String(length=255), nullable=True),
        sa.Column("flow_id", sa.String(length=64), nullable=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column("src_ip", sa.String(length=45), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_ip", sa.String(length=45), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("flow_proto", sa.String(length=16), nullable=True),
        sa.Column("direction", sa.String(length=16), nullable=True),
        sa.Column("flow_state", sa.String(length=16), nullable=True),
        sa.Column("flow_bytes", sa.BigInteger(), nullable=True),
        sa.Column("flow_packets", sa.BigInteger(), nullable=True),
        sa.Column("owner_process", sa.String(length=255), nullable=True),
        sa.Column("dns_qname", sa.String(length=255), nullable=True),
        sa.Column("flow_sensor", sa.String(length=64), nullable=True),
        sa.Column("flow_truncated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_flow_records_agent_id", "flow_records", ["agent_id"])
    op.create_index("ix_flow_records_exporter", "flow_records", ["exporter"])
    op.create_index("ix_flow_records_flow_id", "flow_records", ["flow_id"])
    op.create_index("ix_flow_records_timestamp", "flow_records", ["timestamp"])
    op.create_index("ix_flow_records_src_ip", "flow_records", ["src_ip"])
    op.create_index("ix_flow_records_dst_ip", "flow_records", ["dst_ip"])


def downgrade() -> None:
    op.drop_table("flow_records")
