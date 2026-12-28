"""Add one-time setup tokens for first-run administrator creation."""
from alembic import op
import sqlalchemy as sa

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "setup_tokens",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_setup_tokens_token_hash", "setup_tokens", ["token_hash"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_setup_tokens_token_hash", table_name="setup_tokens")
    op.drop_table("setup_tokens")
