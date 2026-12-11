"""Baseline: extensions, schema metadata, and the row-level-security helper used by every scoped table.

Revision ID: 0001
Revises:
Create Date: 2026-11-18
"""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")      # fuzzy search in the UI
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")     # gen_random_uuid()

    op.create_table(
        "schema_info",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", sa.Text, nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.execute("INSERT INTO schema_info (key, value) VALUES ('product', 'masterblaster'), ('generation', '2')")

    # Runtime role for the API/worker: a normal (non-superuser) login role, so row-level security binds it.
    from masterblaster.core.config import APP_DB_ROLE, read_secret

    app_password = read_secret("app_db_password", env="MB_APP_DB_PASSWORD")
    if "'" in app_password:
        raise ValueError("app_db_password must not contain a single quote")
    op.execute(f"""
        DO $$ BEGIN
          IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{APP_DB_ROLE}') THEN
            CREATE ROLE {APP_DB_ROLE} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
          END IF;
        END $$;
    """)
    op.execute(f"ALTER ROLE {APP_DB_ROLE} WITH LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{app_password}'")
    op.execute(f"GRANT CONNECT ON DATABASE {op.get_bind().engine.url.database} TO {APP_DB_ROLE}")
    op.execute(f"GRANT USAGE ON SCHEMA public TO {APP_DB_ROLE}")
    # every table/sequence created by migrations from now on is usable (DML only) by the app role
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public "
               f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {APP_DB_ROLE}")
    op.execute(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {APP_DB_ROLE}")
    op.execute(f"GRANT SELECT ON schema_info TO {APP_DB_ROLE}")

    # RLS helper: true when the current transaction may see rows of this scope.
    # Set per transaction by masterblaster.core.db.scoped_session (SET LOCAL mb.all_scopes / mb.scope_ids).
    op.execute("""
        CREATE OR REPLACE FUNCTION mb_scope_allowed(scope uuid) RETURNS boolean
        LANGUAGE sql STABLE AS $$
          SELECT coalesce(current_setting('mb.all_scopes', true), 'off') = 'on'
              OR scope::text = ANY (string_to_array(coalesce(current_setting('mb.scope_ids', true), ''), ','))
        $$;
    """)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS mb_scope_allowed(uuid)")
    op.drop_table("schema_info")
    # the masterblaster_app role is left in place (roles are cluster-wide); drop it manually if needed
