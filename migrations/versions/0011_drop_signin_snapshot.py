"""Drop the per-identity last-sign-in snapshot (MFA / conditional access / protocol of the newest sign-in):
those details stay in the SIEM.

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-22 11:00:00
"""
import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None

COLUMNS = ("last_signin_at", "mfa_satisfied", "mfa_method", "mfa_fresh_challenge", "conditional_access_applied",
           "client_app_type", "is_legacy_auth")


def upgrade() -> None:
    for col in COLUMNS:
        op.drop_column("identity_fact", col)


def downgrade() -> None:
    op.add_column("identity_fact", sa.Column("last_signin_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("identity_fact", sa.Column("mfa_satisfied", sa.Boolean(), nullable=True))
    op.add_column("identity_fact", sa.Column("mfa_method", sa.String(length=100), nullable=True))
    op.add_column("identity_fact", sa.Column("mfa_fresh_challenge", sa.Boolean(), nullable=True))
    op.add_column("identity_fact", sa.Column("conditional_access_applied", sa.Boolean(), nullable=True))
    op.add_column("identity_fact", sa.Column("client_app_type", sa.String(length=100), nullable=True))
    op.add_column("identity_fact", sa.Column("is_legacy_auth", sa.Boolean(), server_default="false", nullable=False))
