"""Posture changes can come from the SIEM's audit logs: source / snapshot optional, ``origin`` says which.

Revision ID: 0014
Revises: 0013
Create Date: 2026-11-22 14:00:00
"""
import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("posture_change", sa.Column("origin", sa.String(length=20), server_default="snapshot",
                                              nullable=False))
    op.alter_column("posture_change", "source_id", nullable=True)
    op.alter_column("posture_change", "snapshot_id", nullable=True)


def downgrade() -> None:
    op.execute("DELETE FROM posture_change WHERE origin = 'audit_log'")
    op.alter_column("posture_change", "snapshot_id", nullable=False)
    op.alter_column("posture_change", "source_id", nullable=False)
    op.drop_column("posture_change", "origin")
