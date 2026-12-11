"""Identity-protection risk detections per identity and risk type (Entra ID Protection UserRiskEvents).

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-22 02:00:00
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "identity_risk",
        sa.Column("identity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("risk_type", sa.String(length=100), nullable=False),
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("level", sa.String(length=20), nullable=True),
        sa.Column("state", sa.String(length=40), nullable=True),
        sa.Column("detail", sa.String(length=200), nullable=True),
        sa.Column("timing", sa.String(length=20), nullable=True),
        sa.Column("last_ip", sa.String(length=64), nullable=True),
        sa.Column("last_country", sa.String(length=64), nullable=True),
        sa.Column("count", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["identity_id"], ["identity.id"], name=op.f("fk_identity_risk_identity_id_identity"),
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scope_id"], ["scope.id"], name=op.f("fk_identity_risk_scope_id_scope"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("identity_id", "risk_type", name=op.f("pk_identity_risk")),
    )
    op.create_index(op.f("ix_identity_risk_scope_id"), "identity_risk", ["scope_id"], unique=False)
    op.execute("ALTER TABLE identity_risk ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE identity_risk FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY identity_risk_scope_isolation ON identity_risk "
               "USING (mb_scope_allowed(scope_id)) WITH CHECK (mb_scope_allowed(scope_id))")


def downgrade() -> None:
    op.drop_index(op.f("ix_identity_risk_scope_id"), table_name="identity_risk")
    op.drop_table("identity_risk")
