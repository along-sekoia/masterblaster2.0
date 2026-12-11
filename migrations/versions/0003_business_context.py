"""Business Context: entity labels, access rules, time-bound context, change requests; API tokens.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-19
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

from masterblaster.business.vocabulary import (
    APP_TRUST,
    ASSET_ROLES,
    CONTEXT_KINDS,
    CRITICALITY,
    IDENTITY_TYPES,
    RULE_TARGET,
    RULE_WHO,
)

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def _in(column, values, nullable=True):
    listed = ", ".join(f"'{v}'" for v in values)
    return f"{column} IS NULL OR {column} IN ({listed})" if nullable else f"{column} IN ({listed})"


def _common(table):
    return [
        sa.Column("id", UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("scope_id", UUID(as_uuid=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=f"pk_{table}"),
        sa.ForeignKeyConstraint(["scope_id"], ["scope.id"], name=f"fk_{table}_scope_id_scope", ondelete="CASCADE"),
    ]


def _ts(name):
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def upgrade() -> None:
    op.create_table(
        "entity_label", *_common("entity_label"),
        sa.Column("entity_type", sa.String(20), nullable=False),
        sa.Column("entity_id", UUID(as_uuid=True), nullable=False),
        sa.Column("criticality", sa.String(20)),
        sa.Column("asset_role", sa.String(40)),
        sa.Column("identity_type", sa.String(40)),
        sa.Column("trust", sa.String(20)),
        sa.Column("sensitivity", JSONB, server_default="[]", nullable=False),
        sa.Column("business_owner", sa.String(200)),
        sa.Column("technical_owner", sa.String(200)),
        sa.Column("department", sa.String(200)),
        sa.Column("notes", sa.Text),
        sa.Column("version", sa.Integer, server_default="1", nullable=False),
        _ts("created_at"), _ts("updated_at"),
        sa.Column("updated_by", sa.String(320)),
        sa.UniqueConstraint("entity_type", "entity_id", name="uq_entity_label_entity"),
        sa.CheckConstraint("entity_type IN ('host', 'identity', 'application')",
                           name="ck_entity_label_entity_type_valid"),
        sa.CheckConstraint(_in("criticality", CRITICALITY), name="ck_entity_label_criticality_valid"),
        sa.CheckConstraint(_in("asset_role", ASSET_ROLES), name="ck_entity_label_asset_role_valid"),
        sa.CheckConstraint(_in("identity_type", IDENTITY_TYPES), name="ck_entity_label_identity_type_valid"),
        sa.CheckConstraint(_in("trust", APP_TRUST), name="ck_entity_label_trust_valid"),
    )
    op.create_table(
        "access_rule", *_common("access_rule"),
        sa.Column("who_kind", sa.String(20), nullable=False),
        sa.Column("who_value", sa.String(320), nullable=False),
        sa.Column("target_kind", sa.String(20), nullable=False),
        sa.Column("target_value", sa.String(320), nullable=False),
        sa.Column("how", JSONB, server_default="[]", nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True)),
        sa.Column("valid_until", sa.DateTime(timezone=True)),
        sa.Column("reason", sa.Text, nullable=False),
        sa.Column("deleted", sa.Boolean, server_default="false", nullable=False),
        sa.Column("version", sa.Integer, server_default="1", nullable=False),
        _ts("created_at"),
        sa.Column("created_by", sa.String(320)),
        _ts("updated_at"),
        sa.Column("updated_by", sa.String(320)),
        sa.CheckConstraint(_in("who_kind", RULE_WHO, False), name="ck_access_rule_who_kind_valid"),
        sa.CheckConstraint(_in("target_kind", RULE_TARGET, False), name="ck_access_rule_target_kind_valid"),
        sa.CheckConstraint("length(trim(reason)) > 0", name="ck_access_rule_reason_required"),
        sa.CheckConstraint("valid_until IS NULL OR valid_from IS NULL OR valid_until > valid_from",
                           name="ck_access_rule_window_valid"),
    )
    op.create_table(
        "context_item", *_common("context_item"),
        sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("body", sa.Text),
        sa.Column("valid_from", sa.DateTime(timezone=True)),
        sa.Column("valid_until", sa.DateTime(timezone=True)),
        sa.Column("entities", JSONB, server_default="[]", nullable=False),
        sa.Column("countries", JSONB, server_default="[]", nullable=False),
        sa.Column("case_id", sa.String(100)),
        sa.Column("source_ref", sa.String(100)),
        sa.Column("closed", sa.Boolean, server_default="false", nullable=False),
        sa.Column("version", sa.Integer, server_default="1", nullable=False),
        _ts("created_at"),
        sa.Column("created_by", sa.String(320)),
        _ts("updated_at"),
        sa.Column("updated_by", sa.String(320)),
        sa.CheckConstraint(_in("kind", CONTEXT_KINDS, False), name="ck_context_item_kind_valid"),
        sa.UniqueConstraint("scope_id", "source_ref", name="uq_context_item_source"),
        sa.CheckConstraint("valid_until IS NULL OR valid_from IS NULL OR valid_until > valid_from",
                           name="ck_context_item_window_valid"),
    )
    op.create_table(
        "change_request", *_common("change_request"),
        sa.Column("action", sa.String(20), nullable=False),
        sa.Column("target_type", sa.String(20), nullable=False),
        sa.Column("target_id", UUID(as_uuid=True), nullable=False),
        sa.Column("payload", JSONB, server_default="{}", nullable=False),
        sa.Column("reason", sa.Text),
        sa.Column("status", sa.String(20), server_default="pending", nullable=False),
        sa.Column("requested_by", sa.String(320), nullable=False),
        _ts("requested_at"),
        sa.Column("decided_by", sa.String(320)),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("decision_note", sa.Text),
        sa.CheckConstraint("action IN ('set_labels', 'delete_rule')", name="ck_change_request_action_valid"),
        sa.CheckConstraint("status IN ('pending', 'approved', 'rejected', 'superseded')",
                           name="ck_change_request_status_valid"),
    )
    op.create_index("ix_change_request_status", "change_request", ["status"])
    for table in ("entity_label", "access_rule", "context_item", "change_request"):
        op.create_index(f"ix_{table}_scope_id", table, ["scope_id"])
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_scope_isolation ON {table} "
                   "USING (mb_scope_allowed(scope_id)) WITH CHECK (mb_scope_allowed(scope_id))")

    op.create_table(
        "api_token",
        sa.Column("id", UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("user_id", UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("prefix", sa.String(16), nullable=False),
        _ts("created_at"),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("revoked", sa.Boolean, server_default="false", nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_api_token"),
        sa.ForeignKeyConstraint(["user_id"], ["app_user.id"], name="fk_api_token_user_id_app_user", ondelete="CASCADE"),
        sa.UniqueConstraint("token_hash", name="uq_api_token_token_hash"),
    )
    op.create_index("ix_api_token_user_id", "api_token", ["user_id"])


def downgrade() -> None:
    for table in ("api_token", "change_request", "context_item", "access_rule", "entity_label"):
        op.drop_table(table)
