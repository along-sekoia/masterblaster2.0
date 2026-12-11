"""Posture changes record whether they are sent to the SIEM (group membership alert setting).

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-20 04:00:00
"""
import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("posture_change", sa.Column("publish", sa.Boolean(), server_default="true", nullable=False))


def downgrade() -> None:
    op.drop_column("posture_change", "publish")
