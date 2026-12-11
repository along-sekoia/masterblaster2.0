"""Group membership changes per identity and group, from directory audit logs.

Revision ID: 0009
Revises: 0008
Create Date: 2026-11-22 07:00:00
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "identity_group_change",
        sa.Column("identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("group_key", sa.String(length=300), nullable=False),
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("group_id", sa.String(length=200), nullable=True),
        sa.Column("group_name", sa.String(length=300), nullable=True),
        sa.Column("last_change", sa.String(length=10), nullable=False),
        sa.Column("last_actor", sa.String(length=320), nullable=True),
        sa.Column("added", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("removed", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["identity_id"], ["identity.id"],
                                name=op.f("fk_identity_group_change_identity_id_identity"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scope_id"], ["scope.id"], name=op.f("fk_identity_group_change_scope_id_scope"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("identity_id", "group_key", name=op.f("pk_identity_group_change")),
    )
    op.create_index(op.f("ix_identity_group_change_scope_id"), "identity_group_change", ["scope_id"], unique=False)
    op.execute("ALTER TABLE identity_group_change ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE identity_group_change FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY identity_group_change_scope_isolation ON identity_group_change "
               "USING (mb_scope_allowed(scope_id)) WITH CHECK (mb_scope_allowed(scope_id))")


def downgrade() -> None:
    op.drop_index(op.f("ix_identity_group_change_scope_id"), table_name="identity_group_change")
    op.drop_table("identity_group_change")
