"""Job run history (docs/SCHEDULER.md, "Measuring"): one row per finished run, kept 30 days.

Revision ID: 0019
Revises: 0018
Create Date: 2026-11-23 13:00:00
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    ts = sa.DateTime(timezone=True)
    op.create_table(
        "job_run",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("job_key", sa.String(80), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("customer_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("started_at", ts, nullable=False),
        sa.Column("finished_at", ts, nullable=False),
        sa.Column("seconds", sa.Float(), nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.ForeignKeyConstraint(["customer_id"], ["customer.id"], name=op.f("fk_job_run_customer_id_customer"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_job_run")),
    )
    for col in ("job_key", "customer_id", "finished_at"):
        op.create_index(op.f(f"ix_job_run_{col}"), "job_run", [col], unique=False)
    op.execute("ALTER TABLE job_run ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE job_run FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY job_run_customer_isolation ON job_run "
               "USING (mb_customer_allowed(customer_id)) WITH CHECK (mb_customer_allowed(customer_id))")


def downgrade() -> None:
    for col in ("finished_at", "customer_id", "job_key"):
        op.drop_index(op.f(f"ix_job_run_{col}"), table_name="job_run")
    op.drop_table("job_run")
