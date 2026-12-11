"""Core spine: tenants, partners, scopes, users, entities, aliases, known addresses, audit log; row-level security.

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-19
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import CIDR, JSONB, UUID

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

SOC_ROLES = "('viewer', 'editor', 'admin')"
PARTNER_ROLES = "('partner_viewer', 'partner_editor', 'partner_admin')"
ENTITY_TYPES = "('host', 'identity', 'application')"
ALIAS_TYPES = ("('hostname', 'fqdn', 'ip', 'upn', 'email', 'sam', 'domain_sam', 'sid', 'object_id', "
               "'process_name', 'app_name', 'path', 'hash')")
ADDRESS_KINDS = "('egress', 'vpn', 'office', 'scanner', 'other')"
SCOPED = ("person", "host", "identity", "application", "alias", "known_address")


def _id():
    return sa.Column("id", UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), nullable=False)


def _created():
    return sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _scope_id(table: str):
    return sa.Column("scope_id", UUID(as_uuid=True), nullable=False)


def _scope_fk(table: str):
    return sa.ForeignKeyConstraint(["scope_id"], ["scope.id"], name=f"fk_{table}_scope_id_scope", ondelete="CASCADE")


def upgrade() -> None:
    # helper for rows that belong to no scope (audit of tenant/partner/user changes)
    op.execute("""
        CREATE OR REPLACE FUNCTION mb_all_scopes() RETURNS boolean LANGUAGE sql STABLE AS $$
          SELECT coalesce(current_setting('mb.all_scopes', true), 'off') = 'on'
        $$;
    """)

    op.create_table(
        "tenant", _id(),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("siem_type", sa.String(50), nullable=False),
        sa.Column("settings", JSONB, server_default="{}", nullable=False),
        sa.Column("secrets_encrypted", sa.Text),
        sa.Column("allow_writes", sa.Boolean, server_default="false", nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_tenant"),
        sa.UniqueConstraint("name", name="uq_tenant_name"),
    )
    op.create_table(
        "partner", _id(),
        sa.Column("name", sa.String(200), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_partner"),
        sa.UniqueConstraint("name", name="uq_partner_name"),
    )
    op.create_table(
        "scope", _id(),
        sa.Column("tenant_id", UUID(as_uuid=True), nullable=False),
        sa.Column("external_id", sa.String(200), nullable=False),
        sa.Column("name", sa.String(300), nullable=False),
        sa.Column("parent_external_id", sa.String(200)),
        sa.Column("partner_id", UUID(as_uuid=True)),
        sa.Column("enabled", sa.Boolean, server_default="false", nullable=False),
        sa.Column("attributes", JSONB, server_default="{}", nullable=False),
        _created(),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_scope"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name="fk_scope_tenant_id_tenant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["partner_id"], ["partner.id"], name="fk_scope_partner_id_partner",
                                ondelete="SET NULL"),
        sa.UniqueConstraint("tenant_id", "external_id", name="uq_scope_tenant_external"),
    )
    op.create_index("ix_scope_tenant_id", "scope", ["tenant_id"])
    op.create_index("ix_scope_partner_id", "scope", ["partner_id"])

    op.create_table(
        "app_user", _id(),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("display_name", sa.String(200)),
        sa.Column("password_hash", sa.String(300)),
        sa.Column("is_active", sa.Boolean, server_default="true", nullable=False),
        sa.Column("soc_role", sa.String(32)),
        sa.Column("partner_id", UUID(as_uuid=True)),
        sa.Column("partner_role", sa.String(32)),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_app_user"),
        sa.ForeignKeyConstraint(["partner_id"], ["partner.id"], name="fk_app_user_partner_id_partner",
                                ondelete="CASCADE"),
        sa.CheckConstraint(
            "(soc_role IS NOT NULL AND partner_id IS NULL AND partner_role IS NULL) OR "
            "(soc_role IS NULL AND partner_id IS NOT NULL AND partner_role IS NOT NULL)",
            name="ck_app_user_soc_xor_partner"),
        sa.CheckConstraint(f"soc_role IS NULL OR soc_role IN {SOC_ROLES}", name="ck_app_user_soc_role_valid"),
        sa.CheckConstraint(f"partner_role IS NULL OR partner_role IN {PARTNER_ROLES}",
                           name="ck_app_user_partner_role_valid"),
    )
    op.create_index("ix_app_user_partner_id", "app_user", ["partner_id"])
    op.create_index("uq_app_user_email_lower", "app_user", [sa.text("lower(email)")], unique=True)

    op.create_table(
        "person", _id(), _scope_id("person"),
        sa.Column("display_name", sa.String(300), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_person"), _scope_fk("person"),
    )
    op.create_table(
        "host", _id(), _scope_id("host"),
        sa.Column("canonical_name", sa.String(300), nullable=False),
        sa.Column("display_name", sa.String(300), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_host"), _scope_fk("host"),
        sa.UniqueConstraint("scope_id", "canonical_name", name="uq_host_scope_name"),
    )
    op.create_table(
        "identity", _id(), _scope_id("identity"),
        sa.Column("canonical_id", sa.String(320), nullable=False),
        sa.Column("display_name", sa.String(320), nullable=False),
        sa.Column("person_id", UUID(as_uuid=True)),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_identity"), _scope_fk("identity"),
        sa.ForeignKeyConstraint(["person_id"], ["person.id"], name="fk_identity_person_id_person",
                                ondelete="SET NULL"),
        sa.UniqueConstraint("scope_id", "canonical_id", name="uq_identity_scope_canonical"),
    )
    op.create_index("ix_identity_person_id", "identity", ["person_id"])
    op.create_table(
        "application", _id(), _scope_id("application"),
        sa.Column("canonical_name", sa.String(300), nullable=False),
        sa.Column("display_name", sa.String(300), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_application"), _scope_fk("application"),
        sa.UniqueConstraint("scope_id", "canonical_name", name="uq_application_scope_name"),
    )
    op.create_table(
        "alias", _id(), _scope_id("alias"),
        sa.Column("entity_type", sa.String(20), nullable=False),
        sa.Column("entity_id", UUID(as_uuid=True), nullable=False),
        sa.Column("alias_type", sa.String(20), nullable=False),
        sa.Column("value_norm", sa.String(400), nullable=False),
        sa.Column("value_raw", sa.String(400), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_alias"), _scope_fk("alias"),
        sa.UniqueConstraint("scope_id", "alias_type", "value_norm", name="uq_alias_scope_type_value"),
        sa.CheckConstraint(f"entity_type IN {ENTITY_TYPES}", name="ck_alias_entity_type_valid"),
        sa.CheckConstraint(f"alias_type IN {ALIAS_TYPES}", name="ck_alias_alias_type_valid"),
    )
    op.create_index("ix_alias_entity", "alias", ["entity_type", "entity_id"])
    op.create_index("ix_alias_value_trgm", "alias", ["value_norm"], postgresql_using="gin",
                    postgresql_ops={"value_norm": "gin_trgm_ops"})
    op.create_table(
        "known_address", _id(), _scope_id("known_address"),
        sa.Column("cidr", CIDR, nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("label", sa.String(300)),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_known_address"), _scope_fk("known_address"),
        sa.UniqueConstraint("scope_id", "cidr", name="uq_known_address_scope_cidr"),
        sa.CheckConstraint(f"kind IN {ADDRESS_KINDS}", name="ck_known_address_kind_valid"),
    )
    for table in SCOPED:
        op.create_index(f"ix_{table}_scope_id", table, ["scope_id"])

    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger, sa.Identity(always=False), nullable=False),
        sa.Column("ts", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("scope_id", UUID(as_uuid=True)),
        sa.Column("actor_user_id", UUID(as_uuid=True)),
        sa.Column("actor_label", sa.String(320), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("entity_type", sa.String(32), nullable=False),
        sa.Column("entity_id", sa.String(64)),
        sa.Column("before", JSONB),
        sa.Column("after", JSONB),
        sa.PrimaryKeyConstraint("id", name="pk_audit_log"),
        sa.ForeignKeyConstraint(["scope_id"], ["scope.id"], name="fk_audit_log_scope_id_scope", ondelete="CASCADE"),
    )
    op.create_index("ix_audit_log_ts", "audit_log", ["ts"])
    op.create_index("ix_audit_log_scope_id", "audit_log", ["scope_id"])

    # --- row-level security -----------------------------------------------------------------------------------------
    def secure(table: str, using: str) -> None:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_scope_isolation ON {table} USING ({using}) WITH CHECK ({using})")

    secure("scope", "mb_scope_allowed(id)")
    for table in SCOPED:
        secure(table, "mb_scope_allowed(scope_id)")
    secure("audit_log", "CASE WHEN scope_id IS NULL THEN mb_all_scopes() ELSE mb_scope_allowed(scope_id) END")
    # audit is append-only for the runtime role
    op.execute("REVOKE UPDATE, DELETE ON audit_log FROM masterblaster_app")


def downgrade() -> None:
    for table in ("audit_log", "known_address", "alias", "application", "identity", "host", "person", "app_user",
                  "scope", "partner", "tenant"):
        op.drop_table(table)
    op.execute("DROP FUNCTION IF EXISTS mb_all_scopes()")
