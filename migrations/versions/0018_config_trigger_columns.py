"""Configuration triggers fire only on configuration (docs/SCHEDULER.md). 0017 notified a re-sync on every update of
tenant / customer / customer_source / customer_destination, including a source's own run status (``last_run``,
``last_stats``) written by each pull: a needless re-sync after every pull. Now an update notifies only when a column
that decides which jobs exist (or how often they run) changes; inserts and deletes always do.

Revision ID: 0018
Revises: 0017
Create Date: 2026-11-23 11:00:00
"""
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None

TABLES = ("tenant", "customer", "customer_source", "customer_destination")
CONFIG = {  # update of any of these columns changes the job list or its cadence
    "tenant": ("settings", "allow_writes", "send_enabled"),
    "customer": ("enabled", "collect_enabled", "tenant_id"),
    "customer_source": ("enabled", "settings", "customer_id"),
    "customer_destination": ("reference",),
}


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_config_changed ON {table}")
        op.execute(f"CREATE TRIGGER {table}_config_added AFTER INSERT OR DELETE ON {table} "
                   "FOR EACH STATEMENT EXECUTE FUNCTION mb_config_changed()")
        changed = " OR ".join(f"OLD.{c} IS DISTINCT FROM NEW.{c}" for c in CONFIG[table])
        op.execute(f"CREATE TRIGGER {table}_config_updated AFTER UPDATE ON {table} FOR EACH ROW "
                   f"WHEN ({changed}) EXECUTE FUNCTION mb_config_changed()")


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_config_updated ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_config_added ON {table}")
        op.execute(f"CREATE TRIGGER {table}_config_changed AFTER INSERT OR UPDATE OR DELETE ON {table} "
                   "FOR EACH STATEMENT EXECUTE FUNCTION mb_config_changed()")
