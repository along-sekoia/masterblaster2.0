"""Phase 3 Business Context services against a real PostgreSQL (skipped without MB_TEST_DATABASE_URL)."""
import secrets
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from masterblaster.business import services as svc
from masterblaster.business.models import AccessRule, ChangeRequest, EntityLabel
from masterblaster.business.vocabulary import effective_criticality, needs_soc_approval
from masterblaster.core import entities, tenancy
from masterblaster.core.access import AccessDenied, context_for, create_user, session_for
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import AuditLog, Customer

SYSTEM = Actor.system("test")


def _pw() -> str:
    return secrets.token_urlsafe(16)


@pytest.fixture
async def world(engines, box):
    """Customers a (partner P1) and b (partner P2); one SOC editor, one P1 editor, one P1 viewer."""
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name="T", siem_type="fake",
                                             settings={"customers": "a,b", "region": "eu", "api_key": "k" * 24})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        p1 = await tenancy.create_partner(s, SYSTEM, "P1")
        p2 = await tenancy.create_partner(s, SYSTEM, "P2")
        customers = {sc.external_id: sc for sc in (await s.scalars(select(Customer))).all()}
        await tenancy.assign_customer(s, SYSTEM, customers["a"], p1)
        await tenancy.assign_customer(s, SYSTEM, customers["b"], p2)
        soc = await create_user(s, SYSTEM, email="soc@example.com", password=_pw(), soc_role="editor")
        ed = await create_user(s, SYSTEM, email="ed@p1.example", password=_pw(), partner=p1,
                               partner_role="partner_editor")
        viewer = await create_user(s, SYSTEM, email="view@p1.example", password=_pw(), partner=p1,
                                   partner_role="partner_viewer")
        host_a = (await entities.upsert(s, SYSTEM, customers["a"].id, "host", "fs01.a.local")).entity
        host_b = (await entities.upsert(s, SYSTEM, customers["b"].id, "host", "fs01.b.local")).entity
        jdoe = (await entities.upsert(s, SYSTEM, customers["a"].id, "identity", "jdoe@a.example")).entity
        ids = {"a": customers["a"].id, "b": customers["b"].id, "host_a": host_a.id, "host_b": host_b.id,
               "jdoe": jdoe.id}
    ctx = {name: await context_for(engines["app"], u) for name, u in
           (("soc", soc), ("ed", ed), ("viewer", viewer))}
    return {"app": engines["app"], "ctx": ctx, **ids}


def test_vocabulary_rules():
    assert effective_criticality(None) == "standard"
    assert effective_criticality("low", "it_admin") == "high"
    assert effective_criticality("tier0", "executive_vip") == "tier0"
    assert needs_soc_approval("criticality", "tier0", is_soc=False)
    assert needs_soc_approval("identity_type", "break_glass", is_soc=False)
    assert not needs_soc_approval("criticality", "high", is_soc=False)
    assert not needs_soc_approval("criticality", "tier0", is_soc=True)


async def test_partner_labels_apply_or_wait_for_approval(world):
    ed, soc = world["ctx"]["ed"], world["ctx"]["soc"]
    async with session_for(world["app"], ed) as s:
        res = await svc.set_labels(s, ed, "host", world["host_a"],
                                   {"criticality": "tier0", "asset_role": "server", "sensitivity": ["regulated_pii"]},
                                   reason="file server for HR")
        assert res.applied == {"asset_role": "server", "sensitivity": ["regulated_pii"]}
        assert res.pending is not None and res.pending.payload == {"criticality": "tier0"}
        assert res.label.criticality is None and res.label.version == 1
        req_id = res.pending.id

    async with session_for(world["app"], soc) as s:
        assert [r.id for r in await svc.pending_requests(s)] == [req_id]
        await svc.decide(s, soc, req_id, approve=True, note="confirmed with the customer")

    async with session_for(world["app"], soc) as s:
        label = await svc.label_for(s, "host", world["host_a"])
        assert (label.criticality, label.asset_role, label.version) == ("tier0", "server", 2)
        assert "approved by soc@example.com" in label.updated_by
        actions = (await s.scalars(select(AuditLog.action).where(AuditLog.customer_id == world["a"]))).all()
        assert {"set_labels", "request_approval", "approve"} <= set(actions)


async def test_newer_request_supersedes_and_reject(world):
    ed, soc = world["ctx"]["ed"], world["ctx"]["soc"]
    async with session_for(world["app"], ed) as s:
        first = (await svc.set_labels(s, ed, "identity", world["jdoe"], {"identity_type": "break_glass"})).pending
        second = (await svc.set_labels(s, ed, "identity", world["jdoe"], {"criticality": "critical"})).pending
    async with session_for(world["app"], soc) as s:
        assert (await s.get(ChangeRequest, first.id)).status == "superseded"
        await svc.decide(s, soc, second.id, approve=False, note="not critical")
        assert await svc.label_for(s, "identity", world["jdoe"]) is None
        with pytest.raises(svc.NotFound):
            await svc.decide(s, soc, second.id, approve=True)


async def test_soc_labels_apply_immediately_and_validation(world):
    soc = world["ctx"]["soc"]
    async with session_for(world["app"], soc) as s:
        res = await svc.set_labels(s, soc, "identity", world["jdoe"], {"identity_type": "break_glass",
                                                                       "criticality": "tier0"})
        assert res.pending is None and res.label.identity_type == "break_glass"
        with pytest.raises(svc.BusinessError):
            await svc.set_labels(s, soc, "identity", world["jdoe"], {"asset_role": "server"})   # host-only label
        with pytest.raises(svc.BusinessError):
            await svc.set_labels(s, soc, "host", world["host_a"], {"criticality": "very_high"})
        unchanged = await svc.set_labels(s, soc, "identity", world["jdoe"], {"criticality": "tier0"})
        assert unchanged.label.version == 1                     # no-op does not bump the version


async def test_partner_isolation_and_viewer_cannot_edit(world):
    ed, viewer = world["ctx"]["ed"], world["ctx"]["viewer"]
    async with session_for(world["app"], ed) as s:
        with pytest.raises(svc.NotFound):                       # other partner's host is invisible
            await svc.set_labels(s, ed, "host", world["host_b"], {"asset_role": "server"})
        with pytest.raises(AccessDenied):
            await svc.create_rule(s, ed, world["b"], who_kind="group", who_value="IT", target_kind="asset_role",
                                  target_value="server", reason="x")
    async with session_for(world["app"], viewer) as s:
        with pytest.raises(AccessDenied):
            await svc.set_labels(s, viewer, "host", world["host_a"], {"asset_role": "server"})
        with pytest.raises(AccessDenied):
            await svc.decide(s, viewer, world["host_a"], approve=True)


async def test_rules_and_partner_delete_needs_approval(world):
    ed, soc = world["ctx"]["ed"], world["ctx"]["soc"]
    async with session_for(world["app"], ed) as s:
        rule = await svc.create_rule(s, ed, world["a"], who_kind="identity", who_value="JDOE@a.example",
                                     target_kind="host", target_value="fs01.a.local", how=["remote_interactive"],
                                     reason="maintains the file server")
        assert rule.who_value == str(world["jdoe"]) and rule.target_value == str(world["host_a"])
        with pytest.raises(svc.BusinessError):
            await svc.create_rule(s, ed, world["a"], who_kind="group", who_value="IT", target_kind="asset_role",
                                  target_value="server", reason="  ")
        with pytest.raises(svc.BusinessError):
            await svc.create_rule(s, ed, world["a"], who_kind="identity", who_value="nobody@a.example",
                                  target_kind="asset_role", target_value="server", reason="x")
        req = await svc.delete_rule(s, ed, rule.id, reason="left the company")
        assert req is not None and len(await svc.list_rules(s, world["a"])) == 1
    async with session_for(world["app"], soc) as s:
        await svc.decide(s, soc, req.id, approve=True)
        assert await svc.list_rules(s, world["a"]) == []
        assert (await s.get(AccessRule, rule.id)).deleted


async def test_soc_deletes_rule_immediately(world):
    soc = world["ctx"]["soc"]
    async with session_for(world["app"], soc) as s:
        rule = await svc.create_rule(s, soc, world["b"], who_kind="identity_type", who_value="msp_technician",
                                     target_kind="criticality", target_value="tier0", reason="MSP admins")
        assert await svc.delete_rule(s, soc, rule.id) is None
        assert await svc.list_rules(s, world["b"]) == []


async def test_context_items(world):
    ed = world["ctx"]["ed"]
    now = datetime.now(UTC)
    async with session_for(world["app"], ed) as s:
        trip = await svc.create_context(s, ed, world["a"], kind="travel", title="Sales trip",
                                        valid_from=now - timedelta(days=1), valid_until=now + timedelta(days=5),
                                        entities=[{"type": "identity", "value": "jdoe@a.example"}],
                                        countries=["fr", "PE"])
        assert trip.countries == ["FR", "PE"] and trip.entities[0]["id"] == str(world["jdoe"])
        assert svc.context_state(trip) == "active"
        later = await svc.create_context(s, ed, world["a"], kind="maintenance_window", title="Patching",
                                         valid_from=now + timedelta(days=2), valid_until=now + timedelta(days=3),
                                         entities=[{"type": "host", "value": "fs01.a.local"}])
        assert svc.context_state(later) == "scheduled"
        for bad in ({"kind": "travel", "title": "t", "valid_until": now + timedelta(days=1), "countries": ["FR"]},
                    {"kind": "maintenance_window", "title": "no end"},
                    {"kind": "open_case", "title": "case"},
                    {"kind": "general_note", "title": "x", "countries": ["France"]},
                    {"kind": "birthday", "title": "x"}):
            with pytest.raises(svc.BusinessError):
                await svc.create_context(s, ed, world["a"], **bad)
        closed = await svc.close_context(s, ed, trip.id)
        assert svc.context_state(closed) == "closed"
        assert len(await svc.list_context(s, world["a"])) == 2


async def test_database_rejects_out_of_vocabulary_values(world):
    from sqlalchemy.exc import DBAPIError

    with pytest.raises(DBAPIError):
        async with session_for(world["app"], world["ctx"]["soc"]) as s:
            s.add(EntityLabel(customer_id=world["a"], entity_type="host", entity_id=world["host_a"],
                              criticality="huge"))
            await s.flush()
