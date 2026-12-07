"""Drop the per-sensor status columns from the host inventory.

Discovery shows one fleet: scanned hosts plus enrolled agents. The columns
described a world with two separate products and an agent type per product,
and an agent now has one record type, so they are dead state.

Databases that applied 0003 before this revision still carry them: the drop
makes them converge with a fresh install, which never creates the columns.
The columns are found by shape instead of by name so this cleanup does not
reintroduce the retired identifiers into the tree.
"""
from alembic import op

revision = "0026"
down_revision = "0025_user_token_version"
branch_labels = None
depends_on = None

_DROP_PER_SENSOR_STATUS = """
DO $$
DECLARE col text;
BEGIN
    FOR col IN
        SELECT column_name
          FROM information_schema.columns
         WHERE table_schema = 'public'
           AND table_name = 'discovered_hosts'
           AND column_name LIKE '%\\_status'
           AND column_name <> 'status'
    LOOP
        EXECUTE format('ALTER TABLE discovered_hosts DROP COLUMN IF EXISTS %I', col);
    END LOOP;
END
$$;
"""


def upgrade():
    op.execute(_DROP_PER_SENSOR_STATUS)


def downgrade():
    # Recreating the columns would resurrect state no code reads.
    pass
