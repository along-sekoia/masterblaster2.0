"""Account changes per identity and kind of change, from directory audit logs.

Revision ID: 0010
Revises: 0009
Create Date: 2026-11-22 09:00:00
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "identity_account_change",
        sa.Column("identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("change", sa.String(length=20), nullable=False),
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("properties", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("account_enabled", sa.Boolean(), nullable=True),
        sa.Column("last_actor", sa.String(length=320), nullable=True),
        sa.Column("count", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["identity_id"], ["identity.id"],
                                name=op.f("fk_identity_account_change_identity_id_identity"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scope_id"], ["scope.id"], name=op.f("fk_identity_account_change_scope_id_scope"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("identity_id", "change", name=op.f("pk_identity_account_change")),
    )
    op.create_index(op.f("ix_identity_account_change_scope_id"), "identity_account_change", ["scope_id"],
                    unique=False)
    op.execute("ALTER TABLE identity_account_change ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE identity_account_change FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY identity_account_change_scope_isolation ON identity_account_change "
               "USING (mb_scope_allowed(scope_id)) WITH CHECK (mb_scope_allowed(scope_id))")


def downgrade() -> None:
    op.drop_index(op.f("ix_identity_account_change_scope_id"), table_name="identity_account_change")
    op.drop_table("identity_account_change")
