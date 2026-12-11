"""SIEM alerts carry the canonical state (schema alert.yml): open | closed, set by the alert mapping, so nothing
downstream reads a SIEM's own status names.

Revision ID: 0015
Revises: 0014
Create Date: 2026-11-22 20:00:00
"""
import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("siem_alert", sa.Column("state", sa.String(length=10), server_default="open", nullable=False))
    op.execute("UPDATE siem_alert SET state = 'closed' WHERE lower(trim(status)) IN ('closed', 'rejected')")
    op.create_check_constraint(op.f("ck_siem_alert_state_valid"), "siem_alert", "state IN ('open', 'closed')")


def downgrade() -> None:
    op.drop_constraint(op.f("ck_siem_alert_state_valid"), "siem_alert", type_="check")
    op.drop_column("siem_alert", "state")
