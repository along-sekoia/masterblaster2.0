"""Terminology: tenant / customer (2026-11-22). The "scope" is the customer everywhere: tables ``scope`` ->
``customer``, ``scope_source`` -> ``customer_source``, ``scope_destination`` -> ``customer_destination``; every
``scope_id`` column -> ``customer_id``; constraint, index and policy names follow; row-level security reads
``mb.customer_ids`` / ``mb.all_customers`` through ``mb_customer_allowed()`` / ``mb_all_customers()``. Stored
connector setting keys follow (``scopes`` -> ``customers``, ``scope_field`` -> ``customer_field``, ``scope_source`` ->
``customer_source``), and audit-log entity types.

Not renamed: the published field ``masterblaster.context.scope_id`` (part of the SIEM format), OAuth ``scopes``.
New tables after this one: policy ``USING (mb_customer_allowed(customer_id))``.

Revision ID: 0016
Revises: 0015
Create Date: 2026-11-22 22:00:00
"""
from alembic import op

# ruff: noqa: S608  (identifiers below are constants of this migration, never input)

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None

TABLES = (("scope", "customer"), ("scope_source", "customer_source"), ("scope_destination", "customer_destination"))
SETTING_KEYS = (("scopes", "customers"), ("scope_field", "customer_field"), ("scope_source", "customer_source"))


def _swap(old: str, new: str, tables, setting_keys, fn_old: tuple[str, str], fn_new: tuple[str, str],
          guc_old: tuple[str, str], guc_new: tuple[str, str]) -> None:
    allowed_new, all_new = fn_new
    op.execute(f"""
        CREATE OR REPLACE FUNCTION {allowed_new}({new} uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
          SELECT coalesce(current_setting('{guc_new[1]}', true), 'off') = 'on'
              OR {new}::text = ANY (string_to_array(coalesce(current_setting('{guc_new[0]}', true), ''), ','))
        $$""")
    op.execute(f"""
        CREATE OR REPLACE FUNCTION {all_new}() RETURNS boolean LANGUAGE sql STABLE AS $$
          SELECT coalesce(current_setting('{guc_new[1]}', true), 'off') = 'on'
        $$""")
    for a, b in tables:
        op.execute(f"ALTER TABLE {a} RENAME TO {b}")
    op.execute(f"""
    DO $$
    DECLARE r record; q text; c text;
    BEGIN
      -- columns
      FOR r IN SELECT table_name FROM information_schema.columns
               WHERE table_schema = 'public' AND column_name = '{old}_id' LOOP
        EXECUTE format('ALTER TABLE %I RENAME COLUMN {old}_id TO {new}_id', r.table_name);
      END LOOP;
      -- constraints (renaming a primary key / unique constraint renames its index too)
      FOR r IN SELECT c.conname, t.relname FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid
               JOIN pg_namespace n ON n.oid = t.relnamespace
               WHERE n.nspname = 'public' AND c.conname LIKE '%{old}%' LOOP
        EXECUTE format('ALTER TABLE %I RENAME CONSTRAINT %I TO %I', r.relname, r.conname,
                       replace(r.conname, '{old}', '{new}'));
      END LOOP;
      -- remaining indexes
      FOR r IN SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND indexname LIKE '%{old}%' LOOP
        EXECUTE format('ALTER INDEX %I RENAME TO %I', r.indexname, replace(r.indexname, '{old}', '{new}'));
      END LOOP;
      -- row-level security: same rule, new functions, new names
      FOR r IN SELECT tablename, policyname, qual, with_check FROM pg_policies WHERE schemaname = 'public' LOOP
        q := replace(replace(r.qual, '{fn_old[0]}(', '{allowed_new}('), '{fn_old[1]}(', '{all_new}(');
        c := replace(replace(coalesce(r.with_check, r.qual), '{fn_old[0]}(', '{allowed_new}('),
                     '{fn_old[1]}(', '{all_new}(');
        EXECUTE format('ALTER POLICY %I ON %I USING (%s) WITH CHECK (%s)', r.policyname, r.tablename, q, c);
        IF r.policyname LIKE '%{old}%' THEN
          EXECUTE format('ALTER POLICY %I ON %I RENAME TO %I', r.policyname, r.tablename,
                         replace(r.policyname, '{old}', '{new}'));
        END IF;
      END LOOP;
    END $$;""")
    op.execute(f"DROP FUNCTION {fn_old[0]}(uuid)")
    op.execute(f"DROP FUNCTION {fn_old[1]}()")
    for a, b in setting_keys:
        op.execute(f"UPDATE tenant SET settings = (settings - '{a}') || jsonb_build_object('{b}', settings -> '{a}') "
                   f"WHERE settings ? '{a}'")
    op.execute(f"UPDATE audit_log SET entity_type = replace(entity_type, '{old}', '{new}') "
               f"WHERE entity_type LIKE '%{old}%'")


def upgrade() -> None:
    _swap("scope", "customer", TABLES, SETTING_KEYS, ("mb_scope_allowed", "mb_all_scopes"),
          ("mb_customer_allowed", "mb_all_customers"), ("mb.scope_ids", "mb.all_scopes"),
          ("mb.customer_ids", "mb.all_customers"))


def downgrade() -> None:
    _swap("customer", "scope", tuple((b, a) for a, b in TABLES), tuple((b, a) for a, b in SETTING_KEYS),
          ("mb_customer_allowed", "mb_all_customers"), ("mb_scope_allowed", "mb_all_scopes"),
          ("mb.customer_ids", "mb.all_customers"), ("mb.scope_ids", "mb.all_scopes"))
