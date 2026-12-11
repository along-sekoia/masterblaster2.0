"""Watermark notes apart from errors; source clean-up after the Microsoft Graph source and per-source intervals went.

- telemetry_watermark.last_note: an incomplete window is a note (recorded), not an error (retried sooner).
- scope_source.interval_minutes dropped: sources run on the customer's context loop (context_interval_hours).
- scope_source kind constraint: BloodHound only (the Graph source was removed; no rows used it).

Revision ID: 0012
Revises: 0011
Create Date: 2026-11-22 12:00:00
"""
import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("telemetry_watermark", sa.Column("last_note", sa.Text(), nullable=True))
    op.execute("UPDATE telemetry_watermark SET last_note = last_error, last_error = NULL "
               "WHERE last_error LIKE '%incomplete%'")           # earlier incomplete windows were stored as errors
    op.drop_column("scope_source", "interval_minutes")
    op.execute("DELETE FROM scope_source WHERE kind = 'entra_graph'")
    op.drop_constraint(op.f("ck_scope_source_kind_valid"), "scope_source", type_="check")
    op.create_check_constraint(op.f("ck_scope_source_kind_valid"), "scope_source", "kind IN ('bloodhound_ce')")


def downgrade() -> None:
    op.drop_constraint(op.f("ck_scope_source_kind_valid"), "scope_source", type_="check")
    op.create_check_constraint(op.f("ck_scope_source_kind_valid"), "scope_source",
                               "kind IN ('bloodhound_ce', 'entra_graph')")
    op.add_column("scope_source", sa.Column("interval_minutes", sa.Integer(), server_default="360", nullable=False))
    op.drop_column("telemetry_watermark", "last_note")
