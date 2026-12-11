"""Alert view: a SIEM alert's subjects judged against business context at the alert's time (reads only)."""
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select

from masterblaster.business import services as svc
from masterblaster.connectors.base import Capability
from masterblaster.connectors.base import Customer as ExtCustomer
from masterblaster.connectors.sekoia.connector import SekoiaConnector
from masterblaster.core import entities, tenancy
from masterblaster.core.access import context_for, create_user
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer
from masterblaster.correlate.alerts import alert_context

SYSTEM = Actor.system("test")
COMMUNITY = str(uuid.uuid4())
FIRED = datetime(2026, 11, 9, 9, 43, tzinfo=UTC)


def sekoia_mock(calls: list):
    def handle(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        p = req.url.path
        if p.endswith("/v1/sic/alerts"):
            assert req.url.params["match[community_uuid]"] == COMMUNITY
            return httpx.Response(200, json={"total": 2, "items": [
                {"uuid": "u1", "short_id": "ALgood", "rule": {"name": "HackTools Suspicious Names"},
                 "urgency": {"current_value": 80, "display": "Urgent"}, "status": {"name": "Pending"},
                 "created_at": int(FIRED.timestamp()), "community_uuid": COMMUNITY},
                {"uuid": "u2", "short_id": "ALbad", "rule": {"name": "Inhibit System Recovery"},
                 "urgency": {"current_value": 80, "display": "Urgent"}, "status": {"name": "Pending"},
                 "created_at": int((FIRED + timedelta(days=1)).timestamp()), "community_uuid": COMMUNITY}]})
        if p.endswith("/v1/sic/alerts/ALgood"):
            return httpx.Response(200, json={"uuid": "u1", "short_id": "ALgood", "community_uuid": COMMUNITY,
                                             "rule": {"name": "HackTools Suspicious Names"},
                                             "created_at": int(FIRED.timestamp())})
        if p.endswith("/events/search/jobs") and req.method == "POST":
            body = json.loads(req.content)
            assert body["visible"] is False and body["term"] == 'alert_short_ids:"ALgood"'
            return httpx.Response(200, json={"uuid": "job1"})
        if p.endswith("/events/search/jobs/job1"):
            return httpx.Response(200, json={"status": 2, "total": 1})
        if p.endswith("/events/search/jobs/job1/events"):
            return httpx.Response(200, json={"items": [{
                "host.name": "pentest-01", "user.name": "mlo", "user.domain": "CORP",
                "process.name": "mimikatz.exe", "process.command_line": "mimikatz.exe sekurlsa::pth"}]})
        return httpx.Response(404, json={})
    return httpx.MockTransport(handle)


def test_sekoia_reads_alerts_and_their_subjects():
    calls = []
    c = SekoiaConnector({"api_url": "https://app.usa1.sekoia.io/api", "api_key": secrets.token_hex(8)},
                        transport=sekoia_mock(calls))
    assert Capability.ALERTS in c.capabilities()
    customer = ExtCustomer(COMMUNITY, "Acme")
    listed = c.list_alerts(customer)
    assert [a["short_id"] for a in listed] == ["ALbad", "ALgood"] and listed[1]["urgency"] == 80
    got = c.alert_subjects(customer, "ALgood")
    assert got["hosts"] == ["pentest-01"] and got["accounts"] == ["CORP" + chr(92) + "mlo"]
    assert got["processes"] == ["mimikatz.exe"] and got["events"] == 1
    writes = [(m, p) for m, p in calls if m != "GET"]
    assert writes == [("POST", "/api/v1/sic/conf/events/search/jobs")]          # an invisible search job only


@pytest.fixture
async def world(engines, box):
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"T-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                             settings={"customers": "acme"})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customer = await s.scalar(select(Customer).where(Customer.tenant_id == tenant.id))
        admin = await create_user(s, SYSTEM, email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                  password=secrets.token_urlsafe(16), soc_role="admin")
        for etype, value, extra in (("host", "pentest-01", []), ("host", "ceo-laptop", []),
                                    ("identity", "mlo@corp.example", ["CORP" + chr(92) + "mlo"]),
                                    ("identity", "ceo@corp.example", ["CORP" + chr(92) + "ceo"]),
                                    ("application", "mimikatz.exe", []), ("application", "vssadmin.exe", [])):
            await entities.upsert(s, SYSTEM, customer.id, etype, value, extra_values=extra)
    ctx = await context_for(engines["app"], admin)
    async with scoped_session(engines["app"], all_customers=True) as s:
        async def label(etype, value, changes):
            ent = (await entities.resolve(s, customer.id, etype, value)).entity
            await svc.set_labels(s, ctx, etype, ent.id, changes)
        await label("host", "ceo-laptop", {"criticality": "critical", "asset_role": "workstation"})
        await label("identity", "ceo@corp.example", {"identity_type": "executive_vip"})
        await label("identity", "mlo@corp.example", {"identity_type": "contractor"})
        await label("application", "mimikatz.exe", {"trust": "prohibited"})
        await svc.create_context(s, ctx, customer.id, kind="change_project", title="Pentest PT-1",
                                 valid_from=FIRED - timedelta(days=5), valid_until=FIRED + timedelta(days=5),
                                 entities=[{"type": "identity", "value": "mlo@corp.example"},
                                           {"type": "host", "value": "pentest-01"}])
        await svc.create_rule(s, ctx, customer.id, who_kind="identity", who_value="mlo@corp.example",
                              target_kind="host", target_value="pentest-01", reason="her pentest laptop")
    return customer


async def test_known_good_and_known_bad(engines, world):
    good = {"short_id": "ALgood", "created_at": FIRED.isoformat(), "hosts": ["pentest-01"],
            "accounts": ["CORP" + chr(92) + "mlo"], "processes": ["mimikatz.exe"]}
    bad = {"short_id": "ALbad", "created_at": (FIRED + timedelta(days=1)).isoformat(), "hosts": ["ceo-laptop"],
           "accounts": ["CORP" + chr(92) + "ceo"], "processes": ["vssadmin.exe"]}
    async with scoped_session(engines["app"], customer_ids=[world.id]) as s:
        g = await alert_context(s, world.id, good)
        b = await alert_context(s, world.id, bad)
        late = await alert_context(s, world.id, {**good, "created_at": (FIRED + timedelta(days=30)).isoformat()})
    assert g["accounts"][0]["name"] == "mlo@corp.example"                     # DOMAIN user resolved
    assert any("Pentest PT-1" in x for x in g["supports_benign"])
    assert g["access"][0]["expected"] and "her pentest laptop" in g["access"][0]["reason"]
    assert any("prohibited" in x for x in g["raises_severity"]) and g["lean"] == "mixed"   # both sides shown
    assert b["lean"] == "raises_severity"
    severity = " | ".join(b["raises_severity"])
    assert "is critical" in severity and "executive vip" in severity
    assert not late["context"] and not any("Pentest" in x for x in late["supports_benign"])  # outside the window
    unknown = await _ctx(engines, world, {"created_at": FIRED.isoformat(), "hosts": ["nowhere"], "accounts": []})
    assert unknown["lean"] == "no_context"


async def _ctx(engines, world, alert):
    async with scoped_session(engines["app"], customer_ids=[world.id]) as s:
        return await alert_context(s, world.id, alert)
