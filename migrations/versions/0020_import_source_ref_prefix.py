"""Context import: imported notes carry the source_ref prefix "import:".

The importer is the only writer of context_item.source_ref, so every ref that does not already use the new prefix is
an earlier import's: keep its record id (the part after the first ":") and put the new prefix in front, so the next
import still finds those notes instead of adding them again.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-10 20:00:00
"""
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE context_item "
               "SET source_ref = 'import:' || substring(source_ref FROM position(':' IN source_ref) + 1) "
               "WHERE source_ref IS NOT NULL AND source_ref NOT LIKE 'import:%'")


def downgrade() -> None:
    pass   # the earlier prefix is not kept; refs stay as they are
