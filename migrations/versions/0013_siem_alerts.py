"""SIEM alerts read on the context loop, the assets they involve (resolved to hosts / identities) and the links.

Revision ID: 0013
Revises: 0012
Create Date: 2026-11-22 13:00:00
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

TABLES = ("siem_alert", "siem_alert_asset", "siem_alert_link")


def _scope_fk(table: str):
    return sa.ForeignKeyConstraint(["scope_id"], ["scope.id"], name=op.f(f"fk_{table}_scope_id_scope"),
                                   ondelete="CASCADE")


def upgrade() -> None:
    ts = sa.DateTime(timezone=True)
    op.create_table(
        "siem_alert",
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("alert_id", sa.String(length=64), nullable=False),
        sa.Column("short_id", sa.String(length=64), nullable=True),
        sa.Column("title", sa.String(length=500), nullable=True),
        sa.Column("rule", sa.String(length=300), nullable=True),
        sa.Column("urgency", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=40), nullable=True),
        sa.Column("created_at", ts, nullable=True),
        sa.Column("updated_at", ts, nullable=True),
        sa.Column("last_seen", ts, nullable=True),
        _scope_fk("siem_alert"),
        sa.PrimaryKeyConstraint("scope_id", "alert_id", name=op.f("pk_siem_alert")),
    )
    op.create_table(
        "siem_alert_asset",
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=400), nullable=True),
        sa.Column("asset_type", sa.String(length=40), nullable=True),
        sa.Column("entity_type", sa.String(length=20), nullable=True),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("resolved_at", ts, nullable=False),
        _scope_fk("siem_alert_asset"),
        sa.PrimaryKeyConstraint("scope_id", "asset_id", name=op.f("pk_siem_alert_asset")),
    )
    op.create_index(op.f("ix_siem_alert_asset_entity_id"), "siem_alert_asset", ["entity_id"], unique=False)
    op.create_table(
        "siem_alert_link",
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("alert_id", sa.String(length=64), nullable=False),
        sa.Column("asset_id", sa.String(length=64), nullable=False),
        _scope_fk("siem_alert_link"),
        sa.PrimaryKeyConstraint("scope_id", "alert_id", "asset_id", name=op.f("pk_siem_alert_link")),
    )
    op.create_index(op.f("ix_siem_alert_link_asset_id"), "siem_alert_link", ["asset_id"], unique=False)
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_scope_isolation ON {table} "
                   "USING (mb_scope_allowed(scope_id)) WITH CHECK (mb_scope_allowed(scope_id))")


def downgrade() -> None:
    op.drop_index(op.f("ix_siem_alert_link_asset_id"), table_name="siem_alert_link")
    op.drop_table("siem_alert_link")
    op.drop_index(op.f("ix_siem_alert_asset_entity_id"), table_name="siem_alert_asset")
    op.drop_table("siem_alert_asset")
    op.drop_table("siem_alert")
