"""The scheduler (docs/SCHEDULER.md): a durable job schedule with leases, resume checkpoints, and the triggers that
wake it. Replaces the worker's 30-second poll.

- ``scheduled_job``: one row per job (collect / directory / publish), its next run, lease, failures, last error.
- ``job_checkpoint``: finished-but-uncommitted work (SOL rows page by page, directory API answers) to resume from.
- ``mb_jobs`` notifications: the worker sleeps until the next run and wakes on these:
  * a job's ``next_run_at`` set or moved;
  * configuration changed (tenant, customer, customer source, destination): the worker re-syncs its jobs;
  * a user edit (audit log row with a user): that customer's publish job is due now (SECURITY DEFINER: the edit's
    session may only see that customer).

Revision ID: 0017
Revises: 0016
Create Date: 2026-11-23 10:00:00
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None

CONFIG_TABLES = ("tenant", "customer", "customer_source", "customer_destination")


def upgrade() -> None:
    ts = sa.DateTime(timezone=True)
    op.create_table(
        "scheduled_job",
        sa.Column("job_key", sa.String(80), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("customer_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("next_run_at", ts, nullable=False),
        sa.Column("status", sa.String(10), server_default="idle", nullable=False),
        sa.Column("lease_owner", sa.String(120), nullable=True),
        sa.Column("lease_until", ts, nullable=True),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("resumed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_started_at", ts, nullable=True),
        sa.Column("last_finished_at", ts, nullable=True),
        sa.Column("last_success_at", ts, nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", ts, server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("kind IN ('collect', 'directory', 'publish')", name=op.f("ck_scheduled_job_kind_valid")),
        sa.CheckConstraint("status IN ('idle', 'running')", name=op.f("ck_scheduled_job_status_valid")),
        sa.ForeignKeyConstraint(["customer_id"], ["customer.id"], name=op.f("fk_scheduled_job_customer_id_customer"),
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name=op.f("fk_scheduled_job_tenant_id_tenant"),
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_id"], ["customer_source.id"],
                                name=op.f("fk_scheduled_job_source_id_customer_source"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("job_key", name=op.f("pk_scheduled_job")),
    )
    op.create_index(op.f("ix_scheduled_job_customer_id"), "scheduled_job", ["customer_id"], unique=False)
    op.create_index("ix_scheduled_job_next_run_at", "scheduled_job", ["next_run_at"], unique=False)
    op.create_table(
        "job_checkpoint",
        sa.Column("customer_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("job_key", sa.String(80), nullable=False),
        sa.Column("scope", sa.String(80), nullable=False),
        sa.Column("key", sa.String(80), nullable=False),
        sa.Column("data", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("updated_at", ts, server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["customer_id"], ["customer.id"], name=op.f("fk_job_checkpoint_customer_id_customer"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("customer_id", "job_key", "scope", "key", name=op.f("pk_job_checkpoint")),
    )
    for table in ("scheduled_job", "job_checkpoint"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_customer_isolation ON {table} "
                   "USING (mb_customer_allowed(customer_id)) WITH CHECK (mb_customer_allowed(customer_id))")

    op.execute("""
        CREATE FUNCTION mb_job_moved() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM pg_notify('mb_jobs', NEW.job_key);
          RETURN NEW;
        END $$""")
    op.execute("""
        CREATE TRIGGER scheduled_job_moved AFTER INSERT OR UPDATE OF next_run_at ON scheduled_job
        FOR EACH ROW EXECUTE FUNCTION mb_job_moved()""")
    op.execute("""
        CREATE FUNCTION mb_config_changed() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM pg_notify('mb_jobs', 'sync');
          RETURN NULL;
        END $$""")
    for table in CONFIG_TABLES:
        op.execute(f"CREATE TRIGGER {table}_config_changed AFTER INSERT OR UPDATE OR DELETE ON {table} "
                   "FOR EACH STATEMENT EXECUTE FUNCTION mb_config_changed()")
    op.execute("""
        CREATE FUNCTION mb_edit_publishes() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = public AS $$
        BEGIN
          UPDATE scheduled_job SET next_run_at = now()
           WHERE kind = 'publish' AND next_run_at > now()
             AND (NEW.customer_id IS NULL OR customer_id = NEW.customer_id);
          RETURN NULL;
        END $$""")
    op.execute("""
        CREATE TRIGGER audit_log_edit_publishes AFTER INSERT ON audit_log
        FOR EACH ROW WHEN (NEW.actor_user_id IS NOT NULL) EXECUTE FUNCTION mb_edit_publishes()""")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS audit_log_edit_publishes ON audit_log")
    op.execute("DROP FUNCTION IF EXISTS mb_edit_publishes()")
    for table in CONFIG_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_config_changed ON {table}")
    op.execute("DROP FUNCTION IF EXISTS mb_config_changed()")
    op.execute("DROP TRIGGER IF EXISTS scheduled_job_moved ON scheduled_job")
    op.execute("DROP FUNCTION IF EXISTS mb_job_moved()")
    op.drop_table("job_checkpoint")
    op.drop_index("ix_scheduled_job_next_run_at", table_name="scheduled_job")
    op.drop_index(op.f("ix_scheduled_job_customer_id"), table_name="scheduled_job")
    op.drop_table("scheduled_job")
