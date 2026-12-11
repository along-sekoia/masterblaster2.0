"""Phase 7: agent guidance per SIEM, managed runbook blocks, pilot readiness and evidence."""
import json
import re
import secrets
import uuid
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import select

from masterblaster.agents import guidance as g
from masterblaster.agents import service as agents
from masterblaster.connectors.base import ProvisioningDisabled
from masterblaster.connectors.elastic.connector import ElasticConnector, ElasticError, render_kql
from masterblaster.connectors.fake.connector import FakeConnector
from masterblaster.connectors.sekoia.connector import SekoiaConnector, render_query
from masterblaster.core import entities, tenancy
from masterblaster.core.access import context_for, create_user
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer
from masterblaster.publish import engine as pub
from masterblaster.publish import service as publish

SYSTEM = Actor.system("test")


def test_guidance_renders_in_each_siems_syntax():
    sk, es = g.instructions(render_query), g.instructions(render_kql)
    assert 'event.dataset:"masterblaster.context" AND masterblaster.context.match_keys:"<value in lowercase>"' in sk
    assert 'event.dataset : "masterblaster.context" and masterblaster.context.match_keys : "<value in lowercase>"' in es
    for text in (sk, es):
        for must in ("record_id", "state:\"active\"", "expected_reason", "blast.summary", "posture_change",
                     "severity_hint", "No context found is normal"):
            assert must in text
    block = g.runbook_block(render_query)
    assert block.startswith("### MasterBlaster customer context") and "Investigation questions" in block


def test_managed_block_is_idempotent_and_leaves_the_rest():
    original = "## Detection rationale\nAnalyst text.\n"
    once = g.merge_block(original, "BLOCK v1")
    assert once.startswith(original.rstrip()) and g.BLOCK_START in once and "BLOCK v1" in once
    assert g.merge_block(once, "BLOCK v1") == once
    twice = g.merge_block(once, "BLOCK v2")
    assert "BLOCK v2" in twice and "BLOCK v1" not in twice and twice.count(g.BLOCK_START) == 1
    assert g.remove_block(twice).strip() == original.strip()
    assert g.merge_block("", "B").startswith(g.BLOCK_START)


def sekoia_mock(store: dict, calls: list):
    def handle(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        if req.url.path.endswith("/runbook"):
            uid = req.url.path.split("/")[-2]
            if req.method == "PUT":
                store[uid] = json.loads(req.content)["content"]
                return httpx.Response(200, json={"content": store[uid]})
            return httpx.Response(200, json={"content": store.get(uid, "")})
        if req.url.path.endswith("/rules-catalog/rules"):
            return httpx.Response(200, json={"items": [{"uuid": "r1", "name": "Suspicious PowerShell", "enabled": True},
                                                       {"uuid": "r2", "name": "MasterBlaster - Tier Zero control added",
                                                        "enabled": True}], "total": 2})
        if req.url.path.endswith("/custom_verdicts"):
            return httpx.Response(200, json={"total": 2, "items": [{"uuid": "v-fp", "label": "False positive"},
                                                                  {"uuid": "v-tp", "label": "True positive"}]})
        if req.url.path.endswith("/sic/alerts"):               # the list API's real verdict shape (no label)
            return httpx.Response(200, json={"total": 3, "items": [
                {"short_id": "ALa", "title": "PowerShell", "verdict_uuid": "v-fp", "verdict": {
                    "uuid": "v-fp", "updated_by_type": "ai", "updated_by": "roy", "confidence": 80,
                    "analysis": "Per MasterBlaster context, jdoe is an it_admin; expected access."}},
                {"short_id": "ALb", "title": "RDP", "verdict_uuid": "v-tp", "verdict": {
                    "uuid": "v-tp", "updated_by_type": "ai", "updated_by": "roy", "analysis": "Unusual source."}},
                {"short_id": "ALc", "title": "Scan", "verdict_uuid": "v-default", "verdict": {
                    "uuid": "v-default", "analysis": None, "updated_by": None, "updated_by_type": None}}]})
        return httpx.Response(404, json={})
    return httpx.MockTransport(handle)


def test_sekoia_runbooks_and_instructions():
    store, calls = {"r1": "## Detection rationale\nWhy.\n"}, []
    ro = SekoiaConnector({"region": "USA1", "api_key": "x" * 16}, transport=sekoia_mock(store, calls))
    assert [r["uuid"] for r in ro.list_rules()] == ["r1", "r2"]
    with pytest.raises(ProvisioningDisabled):
        ro.apply_runbook("r1", "block")
    with pytest.raises(NotImplementedError, match="no public API"):
        ro.apply_guidance(None, "text")
    rw = SekoiaConnector({"region": "USA1", "api_key": "x" * 16}, allow_writes=True,
                         transport=sekoia_mock(store, calls))
    block = g.runbook_block(render_query)
    first = rw.apply_runbook("r1", block)
    assert first["changed"] and first["previous"] == "## Detection rationale\nWhy.\n"
    assert store["r1"].startswith("## Detection rationale") and g.BLOCK_START in store["r1"]
    assert rw.apply_runbook("r1", block)["changed"] is False                 # already up to date: no write
    assert rw.apply_runbook("r1", block, remove=True)["changed"]
    assert g.BLOCK_START not in store["r1"] and "Why." in store["r1"]
    puts = [p for m, p in calls if m == "PUT"]
    assert len(puts) == 2 and all(p.endswith("/rules-catalog/rules/r1/runbook") for p in puts)


@pytest.mark.elastic
def test_elastic_guidance_apply():
    def mock(license_ok: bool, existing: bool, calls: list):
        def handle(req: httpx.Request) -> httpx.Response:
            calls.append((req.method, req.url.path, req.content))
            if not license_ok:
                return httpx.Response(403, json={"message": "Your license does not support AI Assistant."})
            if req.url.path.endswith("/_find"):
                data = [{"id": "p1", "name": "MasterBlaster context"}] if existing else []
                return httpx.Response(200, json={"data": data})
            return httpx.Response(200, json={"success": True})
        return httpx.MockTransport(handle)

    settings = {"url": "http://es.test:9200", "kibana_url": "http://kb.test", "username": "u", "password": "p"}
    with pytest.raises(ProvisioningDisabled):
        ElasticConnector(settings).apply_guidance(None, "x")
    with pytest.raises(ElasticError, match="licence does not include the AI Assistant"):
        ElasticConnector(settings, allow_writes=True, transport=mock(False, False, [])).apply_guidance(None, "x")
    calls = []
    assert ElasticConnector(settings, allow_writes=True, transport=mock(True, False, calls)).apply_guidance(
        None, "guidance") == "created"
    body = json.loads(calls[-1][2])
    assert body["create"][0]["promptType"] == "system" and body["create"][0]["content"] == "guidance"
    calls = []
    assert ElasticConnector(settings, allow_writes=True, transport=mock(True, True, calls)).apply_guidance(
        None, "v2") == "updated"
    assert json.loads(calls[-1][2]) == {"update": [{"id": "p1", "content": "v2"}]}


@pytest.fixture
async def site(engines, box):
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"T-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                             settings={"customers": "a"}, allow_writes=True)
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customer = await s.scalar(select(Customer).where(Customer.tenant_id == tenant.id))
        admin = await create_user(s, SYSTEM, email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                  password=secrets.token_urlsafe(16), soc_role="admin")
        host = (await entities.upsert(s, SYSTEM, customer.id, "host", "dc01.corp.example")).entity
    ctx = await context_for(engines["app"], admin)
    from masterblaster.business import services as svc
    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.set_labels(s, ctx, "host", host.id, {"criticality": "tier0"})
    return {"tenant": tenant, "customer": customer, "ctx": ctx}


async def test_pilot_readiness_tracks_the_pipeline(engines, box, site):
    async with scoped_session(engines["app"], all_customers=True) as s:
        checks = {c["check"]: c for c in await agents.readiness(s, site["customer"].id)}
    assert not checks["Publishing on and destination provisioned"]["ok"]
    assert not checks["A full snapshot delivered in the last week"]["ok"]
    async with scoped_session(engines["app"], all_customers=True) as s:
        (await s.get(Customer, site["customer"].id)).enabled = True
        (await s.get(type(site["tenant"]), site["tenant"].id)).send_enabled = True
    async with scoped_session(engines["app"], all_customers=True) as s:
        await publish.provision(s, box, site["ctx"], site["customer"].id)
    fake = FakeConnector({"customers": "a"}, allow_writes=True)
    now = datetime.now(UTC)
    from datetime import timedelta
    await pub.run_once(engines["app"], box, now=now, connector_factory=lambda t: fake)
    await pub.run_once(engines["app"], box, now=now + timedelta(minutes=3), connector_factory=lambda t: fake)
    async with scoped_session(engines["app"], all_customers=True) as s:
        checks = {c["check"]: c for c in await agents.readiness(s, site["customer"].id)}
    for name in ("Platform writes and sending on for the tenant", "Publishing on and destination provisioned",
                 "A full snapshot delivered in the last week", "Last snapshot verified in the SIEM",
                 "Delivery not retrying", "Business context published"):
        assert checks[name]["ok"], (name, checks[name])
    assert not checks["Telemetry collection on"]["ok"]


async def test_pilot_evidence_counts_citations(engines, box, site, monkeypatch):
    store, calls = {}, []
    sk = SekoiaConnector({"region": "USA1", "api_key": "x" * 16}, transport=sekoia_mock(store, calls))
    async with scoped_session(engines["app"], all_customers=True) as s:
        t = await s.get(type(site["tenant"]), site["tenant"].id)
        t.siem_type = "sekoia"
    monkeypatch.setattr(agents, "connector_for", lambda tenant, box: sk)
    async with scoped_session(engines["app"], all_customers=True) as s:
        ev = await agents.evidence(s, box, site["ctx"], site["customer"].id, 7)
    assert (ev["alerts"], ev["with_verdict"], ev["citing_masterblaster"]) == (3, 2, 1)
    assert ev["verdicts_by"] == {"ai": 2} and ev["examples"][0]["short_id"] == "ALa"
    assert ev["examples"][0]["verdict"] == "False positive"
    alert_calls = [p for m, p in calls if p.endswith("/sic/alerts")]
    assert alert_calls and {m for m, _ in calls} == {"GET"}                     # read only


async def test_agent_pages_render(engines, box, site):
    from masterblaster.api.main import create_app
    from masterblaster.core.access import hash_password
    from masterblaster.core.models import AppUser
    pw = secrets.token_urlsafe(16)
    async with scoped_session(engines["app"], all_customers=True) as s:
        (await s.get(AppUser, site["ctx"].user_id)).password_hash = hash_password(pw)
    app = create_app(engine=engines["app"], box=box, secret_key=secrets.token_urlsafe(32), cookie_secure=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test") as c:
        page = await c.get("/login")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        await c.post("/login", data={"email": site["ctx"].email, "password": pw, "next": "/", "csrf": csrf})
        agents_page = await c.get(f"/admin/tenants/{site['tenant'].id}/agents")
        assert agents_page.status_code == 200 and "MasterBlaster customer context" in agents_page.text
        pub_page = await c.get(f"/admin/publish/{site['customer'].id}", params={"evidence": 1})
        assert "AI agent pilot" in pub_page.text and "review the AI Assistant conversations by hand" in pub_page.text
        admin_page = await c.get("/admin")
        assert f"/admin/tenants/{site['tenant'].id}/agents" in admin_page.text
