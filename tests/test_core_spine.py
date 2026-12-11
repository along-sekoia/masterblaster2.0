"""Phase 1 core spine against a real PostgreSQL (skipped without MB_TEST_DATABASE_URL)."""
import secrets

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

import masterblaster.business.models  # noqa: F401  (registers Business Context tables on Base.metadata)
import masterblaster.machine.models  # noqa: F401
import masterblaster.publish.models  # noqa: F401  (registers publish tables on Base.metadata)
import masterblaster.scheduler.models  # noqa: F401
import masterblaster.sources.models  # noqa: F401
from masterblaster.core import entities, tenancy
from masterblaster.core.access import (
    AccessDenied,
    authenticate,
    context_for,
    create_user,
    session_for,
)
from masterblaster.core.audit import Actor
from masterblaster.core.db import Base, scoped_session
from masterblaster.core.models import AppUser, AuditLog, Customer, Host, Tenant

pytestmark = pytest.mark.db
SYSTEM = Actor.system("test")
# throwaway passwords generated per run: no credential literals in the repository
PW = {k: secrets.token_urlsafe(16) for k in ("soc", "p1", "p1_admin", "p2", "new", "x", "dup", "wrong")}


async def _setup(engines, box):
    """Tenant with customers a,b,c; partner P1 owns a, P2 owns b; c is unassigned."""
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name="Test SIEM", siem_type="fake",
                                             settings={"customers": "a,b,c", "region": "eu", "api_key": "k" * 24})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        p1 = await tenancy.create_partner(s, SYSTEM, "Partner One")
        p2 = await tenancy.create_partner(s, SYSTEM, "Partner Two")
        customers = {sc.external_id: sc for sc in (await s.scalars(select(Customer))).all()}
        await tenancy.assign_customer(s, SYSTEM, customers["a"], p1)
        await tenancy.assign_customer(s, SYSTEM, customers["b"], p2)
        soc = await create_user(s, SYSTEM, email="soc@example.com", password=PW["soc"], soc_role="admin")
        u1 = await create_user(s, SYSTEM, email="Editor@P1.example", password=PW["p1"], partner=p1,
                               partner_role="partner_editor")
        a1 = await create_user(s, SYSTEM, email="admin@p1.example", password=PW["p1_admin"], partner=p1,
                               partner_role="partner_admin")
        await entities.upsert(s, SYSTEM, customers["a"].id, "host", "fs01.a.local")
        await entities.upsert(s, SYSTEM, customers["b"].id, "host", "fs01.b.local")
    return {"tenant": tenant, "p1": p1, "p2": p2, "customers": {k: v.id for k, v in customers.items()},
            "soc": soc, "u1": u1, "a1": a1}


async def test_models_and_migrations_do_not_drift(engines):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    def diff(sync_conn):
        ctx = MigrationContext.configure(sync_conn, opts={"compare_type": True})
        return [d for d in compare_metadata(ctx, Base.metadata)
                if not (isinstance(d, tuple) and d[0] in ("remove_table",) and d[1].name in ("alembic_version",
                                                                                              "schema_info"))]

    async with engines["owner"].connect() as conn:
        assert await conn.run_sync(diff) == []


async def test_tenant_secrets_are_encrypted_at_rest(engines, box):
    env = await _setup(engines, box)
    async with engines["owner"].connect() as conn:
        raw = (await conn.execute(text("SELECT settings::text, secrets_encrypted FROM tenant"))).one()
    assert "k" * 24 not in raw[0] and "k" * 24 not in raw[1] and raw[1].startswith("mbenc:v1:")
    connector = tenancy.connector_for(env["tenant"], box)
    assert connector.settings["api_key"] == "k" * 24 and connector.allow_writes is False
    async with engines["owner"].connect() as conn:
        audit = (await conn.execute(text("SELECT string_agg(after::text, ' ') FROM audit_log"))).scalar_one()
    assert "k" * 24 not in audit and "secret_fields_set" in audit


async def test_tenant_settings_are_validated(engines, box):
    async with scoped_session(engines["app"], all_customers=True) as s:
        with pytest.raises(tenancy.TenancyError, match="Unknown setting"):
            await tenancy.create_tenant(s, box, SYSTEM, name="x", siem_type="fake", settings={"nope": 1})
        with pytest.raises(tenancy.TenancyError, match="one of"):
            await tenancy.create_tenant(s, box, SYSTEM, name="x", siem_type="fake", settings={"region": "mars"})
        with pytest.raises(tenancy.TenancyError, match="Unknown SIEM"):
            await tenancy.create_tenant(s, box, SYSTEM, name="x", siem_type="splunk-ish", settings={})


async def test_customer_sync_is_idempotent_and_never_deletes(engines, box):
    env = await _setup(engines, box)
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await s.get(Tenant, env["tenant"].id)
        again = await tenancy.sync_customers(s, box, SYSTEM, tenant)
        assert again.created == [] and again.unchanged == 3
        await tenancy.update_tenant_settings(s, box, SYSTEM, tenant, {"customers": "a,b"})
        shrunk = await tenancy.sync_customers(s, box, SYSTEM, tenant)
        assert shrunk.missing == ["Customer c"]
        assert len((await s.scalars(select(Customer))).all()) == 3


async def test_partner_users_only_see_their_customers(engines, box):
    env = await _setup(engines, box)
    async with scoped_session(engines["app"], all_customers=True) as s:
        u1 = await s.get(AppUser, env["u1"].id)
        soc = await s.get(AppUser, env["soc"].id)
    ctx_p1, ctx_soc = await context_for(engines["app"], u1), await context_for(engines["app"], soc)
    assert ctx_p1.customer_ids == frozenset({env["customers"]["a"]})

    async with session_for(engines["app"], ctx_p1) as s:
        assert {h.canonical_name for h in (await s.scalars(select(Host))).all()} == {"fs01.a.local"}
        assert {sc.external_id for sc in (await s.scalars(select(Customer))).all()} == {"a"}
        other = await entities.resolve(s, env["customers"]["b"], "host", "fs01.b.local")
        assert other.known is False                              # RLS: another partner's entity does not exist
        with pytest.raises(DBAPIError):                          # and cannot be written into
            await entities.upsert(s, ctx_p1.actor, env["customers"]["b"], "host", "evil.b.local")

    async with session_for(engines["app"], ctx_soc) as s:
        assert len((await s.scalars(select(Host))).all()) == 2

    ctx_p1.require_edit(env["customers"]["a"])
    with pytest.raises(AccessDenied):
        ctx_p1.require_edit(env["customers"]["b"])
    with pytest.raises(AccessDenied):
        ctx_p1.require_soc_admin()


async def test_partner_without_customers_sees_nothing(engines, box):
    env = await _setup(engines, box)
    async with scoped_session(engines["app"], all_customers=True) as s:
        u2 = await create_user(s, SYSTEM, email="u@p2.example", password=PW["p2"],
                               partner=await s.merge(env["p2"]), partner_role="partner_viewer")
        await tenancy.assign_customer(s, SYSTEM, await s.get(Customer, env["customers"]["b"]), None)
    ctx = await context_for(engines["app"], u2)
    assert ctx.customer_ids == frozenset()
    async with session_for(engines["app"], ctx) as s:
        assert (await s.scalars(select(Host))).all() == []


async def test_user_admin_rules_and_login(engines, box):
    env = await _setup(engines, box)
    async with scoped_session(engines["app"], all_customers=True) as s:
        a1 = await s.get(AppUser, env["a1"].id)
        ctx_a1 = await context_for(engines["app"], a1)
        await create_user(s, ctx_a1, email="new@p1.example", password=PW["new"],
                          partner=await s.merge(env["p1"]), partner_role="partner_viewer")
        with pytest.raises(AccessDenied):
            await create_user(s, ctx_a1, email="x@p2.example", password=PW["x"],
                              partner=await s.merge(env["p2"]), partner_role="partner_viewer")
        with pytest.raises(AccessDenied):
            await create_user(s, ctx_a1, email="x@soc.example", password=PW["x"], soc_role="admin")
        assert (await authenticate(s, "editor@p1.EXAMPLE", PW["p1"])) is not None   # case-insensitive
        assert (await authenticate(s, "editor@p1.example", PW["wrong"])) is None
        assert (await authenticate(s, "nobody@p1.example", PW["p1"])) is None
    with pytest.raises(DBAPIError):   # e-mail is unique regardless of case
        async with scoped_session(engines["app"], all_customers=True) as s:
            await create_user(s, SYSTEM, email="EDITOR@p1.example", password=PW["dup"],
                              partner=await s.merge(env["p1"]), partner_role="partner_viewer")


async def test_entity_resolution_across_forms(engines, box):
    env = await _setup(engines, box)
    a, b = env["customers"]["a"], env["customers"]["b"]
    async with scoped_session(engines["app"], all_customers=True) as s:
        r = await entities.upsert(s, SYSTEM, a, "host", "fs01.a.local", extra_values=["10.0.0.5"])
        assert r.created is False and "ip:10.0.0.5" in r.added_aliases
        for form in ("FS01", "fs01.a.local", "10.0.0.5"):
            res = await entities.resolve(s, a, "host", form)
            assert res.known and res.entity.id == r.entity.id
        assert (await entities.resolve(s, a, "host", "10.0.0.5")).matched_on == "ip"

        twin = await entities.upsert(s, SYSTEM, a, "host", "fs01.other.local")   # same short name, other domain
        assert twin.created and twin.entity.id != r.entity.id                    # never merged
        assert "hostname:fs01" in twin.conflicts
        assert (await entities.resolve(s, a, "host", "fs01.other.local")).entity.id == twin.entity.id

        ident = await entities.upsert(s, SYSTEM, a, "identity", "CORP\\jdoe", extra_values=["jdoe@corp.example"])
        assert ident.created
        for form in ("corp\\JDOE", "JDoe@Corp.Example", "jdoe"):
            assert (await entities.resolve(s, a, "identity", form)).entity.id == ident.entity.id

        other = await entities.upsert(s, SYSTEM, a, "identity", "OTHER\\jdoe")   # same sam, other domain
        assert other.created and "sam:jdoe" in other.conflicts                   # reported, never re-pointed
        assert (await entities.resolve(s, a, "identity", "jdoe")).entity.id == ident.entity.id

        assert (await entities.upsert(s, SYSTEM, b, "identity", "CORP\\jdoe")).created   # customers are separate

        person = await entities.link_person(s, SYSTEM, [ident.entity], "J. Doe")
        assert ident.entity.person_id == person.id

        await entities.add_known_address(s, SYSTEM, a, "203.0.113.0/24", "egress", "office egress")
        await entities.add_known_address(s, SYSTEM, a, "203.0.113.10/32", "scanner", "vuln scanner")
        hits = await entities.match_address(s, a, "203.0.113.10")
        assert [h.kind for h in hits] == ["scanner", "egress"]
        assert await entities.match_address(s, b, "203.0.113.10") == []


async def test_audit_log_is_append_only_for_the_app(engines, box):
    await _setup(engines, box)
    async with scoped_session(engines["app"], all_customers=True) as s:
        rows = (await s.scalars(select(AuditLog))).all()
        assert {r.action for r in rows} >= {"create", "discover", "assign_partner"}
    for stmt in ("UPDATE audit_log SET action = 'x'", "DELETE FROM audit_log"):
        with pytest.raises(DBAPIError):
            async with scoped_session(engines["app"], all_customers=True) as s:
                await s.execute(text(stmt))
