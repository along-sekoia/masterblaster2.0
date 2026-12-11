"""Publish: tenant send switch, scope destinations, published-record state, outbox, snapshot runs.

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-19
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

from masterblaster.core.config import APP_DB_ROLE

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def _scope(table, primary_key=False):
    return [sa.Column("scope_id", UUID(as_uuid=True), nullable=False),
            sa.ForeignKeyConstraint(["scope_id"], ["scope.id"], name=f"fk_{table}_scope_id_scope", ondelete="CASCADE")]


def _ts(name, nullable=False):
    if nullable:
        return sa.Column(name, sa.DateTime(timezone=True))
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def upgrade() -> None:
    op.add_column("tenant", sa.Column("send_enabled", sa.Boolean, server_default="false", nullable=False))

    op.create_table(
        "scope_destination", *_scope("scope_destination"),
        sa.Column("reference", JSONB, server_default="{}", nullable=False),
        sa.Column("secret_encrypted", sa.Text),
        _ts("provisioned_at"),
        sa.Column("provisioned_by", sa.String(320)),
        sa.PrimaryKeyConstraint("scope_id", name="pk_scope_destination"),
    )
    op.create_table(
        "published_record", *_scope("published_record"),
        sa.Column("record_id", sa.String(100), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("state", sa.String(20), nullable=False),
        sa.Column("payload", JSONB, server_default="{}", nullable=False),
        sa.Column("version", sa.BigInteger, nullable=False),
        sa.Column("revoked", sa.Boolean, server_default="false", nullable=False),
        _ts("changed_at"),
        sa.PrimaryKeyConstraint("scope_id", "record_id", name="pk_published_record"),
    )
    op.create_table(
        "outbox",
        sa.Column("id", sa.BigInteger, sa.Identity(always=False), nullable=False),
        *_scope("outbox"),
        sa.Column("record_id", sa.String(100), nullable=False),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("snapshot_id", sa.String(64)),
        sa.Column("payload", JSONB, nullable=False),
        sa.Column("status", sa.String(10), server_default="pending", nullable=False),
        sa.Column("attempts", sa.Integer, server_default="0", nullable=False),
        _ts("next_attempt_at"),
        sa.Column("last_error", sa.Text),
        sa.Column("event_id", sa.String(100)),
        _ts("created_at"),
        _ts("sent_at", nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_outbox"),
        sa.CheckConstraint("kind IN ('delta', 'revoke', 'digest', 'snapshot', 'marker')", name="ck_outbox_kind_valid"),
        sa.CheckConstraint("status IN ('pending', 'sent', 'dropped')", name="ck_outbox_status_valid"),
    )
    op.create_index("ix_outbox_scope_id", "outbox", ["scope_id"])
    op.create_index("ix_outbox_status", "outbox", ["status"])
    op.create_index("ix_outbox_snapshot_id", "outbox", ["snapshot_id"])
    op.create_table(
        "snapshot_run",
        sa.Column("id", sa.String(64), nullable=False),
        *_scope("snapshot_run"),
        sa.Column("trigger", sa.String(20), nullable=False),
        _ts("started_at"),
        sa.Column("total", sa.Integer, nullable=False),
        _ts("delivered_at", nullable=True),
        _ts("verified_at", nullable=True),
        sa.Column("verified_count", sa.Integer),
        sa.Column("verify_status", sa.String(10)),
        sa.Column("verify_detail", sa.Text),
        sa.PrimaryKeyConstraint("id", name="pk_snapshot_run"),
        sa.CheckConstraint("verify_status IS NULL OR verify_status IN ('ok', 'missing', 'error')",
                           name="ck_snapshot_run_verify_status_valid"),
    )
    op.create_index("ix_snapshot_run_scope_id", "snapshot_run", ["scope_id"])
    op.execute("CREATE SEQUENCE mb_publish_version")
    op.execute(f"GRANT USAGE, SELECT ON SEQUENCE mb_publish_version TO {APP_DB_ROLE}")
    for table in ("scope_destination", "published_record", "outbox", "snapshot_run"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_scope_isolation ON {table} "
                   "USING (mb_scope_allowed(scope_id)) WITH CHECK (mb_scope_allowed(scope_id))")


def downgrade() -> None:
    op.execute("DROP SEQUENCE IF EXISTS mb_publish_version")
    for table in ("snapshot_run", "outbox", "published_record", "scope_destination"):
        op.drop_table(table)
    op.drop_column("tenant", "send_enabled")
