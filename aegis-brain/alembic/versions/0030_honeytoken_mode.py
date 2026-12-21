"""Add honeytoken mode (defense/lab).

Existing rows were generated with the old obvious-marker content, so they are
backfilled as ``lab``; new rows default to ``defense`` in the model.
"""
from alembic import op
import sqlalchemy as sa

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "honeytoken_files",
        sa.Column("mode", sa.String(length=16), nullable=False, server_default="lab"),
    )


def downgrade() -> None:
    op.drop_column("honeytoken_files", "mode")
