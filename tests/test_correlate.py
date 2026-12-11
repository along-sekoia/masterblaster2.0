"""Phase 6: Business Context judges observed access and posture; profiles; starter detection rules (+ live Elastic)."""
import os
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select

from masterblaster.business import services as svc
from masterblaster.connectors.base import Customer, ProvisioningDisabled
from masterblaster.connectors.elastic.connector import ElasticConnector, render_kql
from masterblaster.connectors.fake.connector import FakeConnector
from masterblaster.connectors.sekoia.connector import SekoiaConnector, render_sigma
from masterblaster.core import tenancy
from masterblaster.core.access import context_for, create_user
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer as CustomerRow
from masterblaster.core.models import Host, Identity
from masterblaster.correlate import rules as detection
from masterblaster.machine import collect
from masterblaster.machine import queries as mq
from masterblaster.publish import engine as pub
from masterblaster.publish import service as publish
from masterblaster.publish.records import CustomerInfo, Record, flat_keys, to_event
from masterblaster.schema.fields import load
from masterblaster.sources import bloodhound as bh
from masterblaster.sources import service as sources
from masterblaster.sources.posture import apply_snapshot
from tests.test_machine import _load_fake

SYSTEM = Actor.system("test")
WINDOW = 3650


@pytest.fixture
async def demo(engines, box):
    """1.x sample telemetry collected for one customer, plus a SOC admin."""
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"T-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                             settings={"customers": "acme"}, allow_writes=True)
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customer = await s.scalar(select(CustomerRow).where(CustomerRow.tenant_id == tenant.id))
        admin = await create_user(s, SYSTEM, email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                  password=secrets.token_urlsafe(16), soc_role="admin")
    fake = FakeConnector({"customers": "acme"}, allow_writes=True)
    _load_fake(fake, "acme")
    await collect.collect_customer(engines["app"], fake, customer, max_pages=1000)
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        hosts = {h.display_name: h.id for h in (await s.scalars(select(Host))).all()}
        idents = {i.canonical_id: i.id for i in (await s.scalars(select(Identity))).all()}
    return {"tenant": tenant, "customer": customer, "ctx": await context_for(engines["app"], admin), "hosts": hosts,
            "idents": idents, "fake": fake}


async def _account(engines, demo, host: str, account: str) -> dict:
    async with scoped_session(engines["app"], customer_ids=[demo["customer"].id]) as s:
        ctx = await mq.host_context(s, demo["hosts"][host], WINDOW)
    return next(a for a in ctx["accounts"] if a["account"] == account)


async def test_rules_flip_edges(engines, box, demo):
    web, bob = "WEB-PRD-04.corp.local", "admin_bob@corp.local"
    before = await _account(engines, demo, web, bob)
    assert before["expected"] is False and before["how"] == ["remote_interactive"] and before["excluded"] is None
    assert before["severity_hint"] == "medium" and "object:standard" in before["impact"]
    ctx = demo["ctx"]
    async with scoped_session(engines["app"], all_customers=True) as s:                 # wrong "how": still unexpected
        wrong = await svc.create_rule(s, ctx, demo["customer"].id, who_kind="identity", who_value=bob,
                                      target_kind="host", target_value=web, how=["network"], reason="file copies")
    assert (await _account(engines, demo, web, bob))["expected"] is False
    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.delete_rule(s, ctx, wrong.id)
        await svc.create_rule(s, ctx, demo["customer"].id, who_kind="identity", who_value=bob, target_kind="host",
                              target_value=web, how=["remote_interactive"], reason="web admin via RDP")
    after = await _account(engines, demo, web, bob)
    assert after["expected"] is True and "web admin via RDP" in after["expected_reason"]
    assert after["severity_hint"] == "info"

    # identity type -> machine-derived asset role (web_server counts as "server")
    jdoe = "jdoe@corp.local"
    assert (await _account(engines, demo, web, jdoe))["expected"] is False
    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.set_labels(s, ctx, "identity", demo["idents"][jdoe], {"identity_type": "it_admin"})
        await svc.create_rule(s, ctx, demo["customer"].id, who_kind="identity_type", who_value="it_admin",
                              target_kind="asset_role", target_value="server", reason="IT admins manage servers")
    assert (await _account(engines, demo, web, jdoe))["expected"] is True

    # labels raise the stakes of what is still unexpected
    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.set_labels(s, ctx, "host", demo["hosts"][web], {"criticality": "tier0"})
    carol = await _account(engines, demo, web, "admin_carol@corp.local")
    assert carol["expected"] is False and carol["severity_hint"] == "critical"

    # a maintenance window on the host makes everything on it expected while it is active
    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.create_context(s, ctx, demo["customer"].id, kind="maintenance_window", title="IIS patching",
                                 valid_until=datetime.now(UTC) + timedelta(hours=2),
                                 entities=[{"type": "host", "value": web}])
    carol = await _account(engines, demo, web, "admin_carol@corp.local")
    assert carol["expected"] and "IIS patching" in carol["expected_reason"]


async def test_group_rules_use_directory_membership(engines, box, demo):
    async with scoped_session(engines["app"], all_customers=True) as s:
        src = await sources.add_source(s, box, demo["ctx"], demo["customer"].id, kind="bloodhound_ce", name="BH",
                                       settings={"url": "http://bh.test", "token_id": "i",
                                                 "token_key": secrets.token_hex(8)})
    async with scoped_session(engines["app"], customer_ids=[demo["customer"].id]) as s:
        await apply_snapshot(s, demo["customer"].id, src.id, {bh.Fact(
            "member_of", "asmith@corp.local", "WEB ADMINS@CORP.LOCAL", "identity", "group")}, datetime.now(UTC))
        reached = await mq.blast_from_identity(s, demo["idents"]["asmith@corp.local"], WINDOW)
        target = next(h["host"] for h in reached["hosts"] if not h["expected"])
        await svc.create_rule(s, demo["ctx"], demo["customer"].id, who_kind="group", who_value="Web Admins",
                              target_kind="host", target_value=target, reason="web team")
    rows = [a for a in (await _account_all(engines, demo, target)) if a["account"] == "asmith@corp.local"]
    assert rows and rows[0]["expected"] and "web team" in rows[0]["expected_reason"]


async def _account_all(engines, demo, host):
    async with scoped_session(engines["app"], customer_ids=[demo["customer"].id]) as s:
        return (await mq.host_context(s, demo["hosts"][host], WINDOW))["accounts"]


async def test_noise_is_listed_not_counted(engines, box, demo):
    async with scoped_session(engines["app"], customer_ids=[demo["customer"].id]) as s:
        blast = await mq.blast_from_host(s, demo["hosts"]["WEB-PRD-04.corp.local"], WINDOW)
    system = next(a for a in blast["accounts"] if a["account"] == "SYSTEM")
    assert system["excluded"] == "built-in account"
    assert "excluded as noise" in blast["summary"]
    async with scoped_session(engines["app"], all_customers=True) as s:                  # a labelled scanner
        for name in ("WKS-JDOE.corp.local", "WKS-ASMITH.corp.local", "WKS-BWHITE.corp.local", "CI-01.corp.local",
                     "DC-01.corp.local", "DC-02.corp.local", "WEB-PRD-04.corp.local"):
            await svc.set_labels(s, demo["ctx"], "host", demo["hosts"][name], {"asset_role": "scanner"})
    others = [h for h in demo["hosts"] if h not in ("WKS-JDOE.corp.local", "WKS-ASMITH.corp.local",
                                                     "WKS-BWHITE.corp.local", "CI-01.corp.local", "DC-01.corp.local",
                                                     "DC-02.corp.local", "WEB-PRD-04.corp.local")]
    reasons = {a["excluded"] for h in others for a in await _account_all(engines, demo, h)}
    assert "only from scanners" in reasons                     # every source of those logons is a scanner
    on_scanner = await _account_all(engines, demo, "WEB-PRD-04.corp.local")
    assert all(a["excluded"] for a in on_scanner)                 # every logon on a scanner is noise
    assert {a["excluded"] for a in on_scanner} <= {"built-in account", "only from scanners", "scanner host"}


async def test_profiles_publish_when_they_change(engines, box, demo):
    async with scoped_session(engines["app"], all_customers=True) as s:
        sc = await s.get(CustomerRow, demo["customer"].id)
        sc.enabled = True
        (await s.get(type(demo["tenant"]), demo["tenant"].id)).send_enabled = True
    async with scoped_session(engines["app"], all_customers=True) as s:
        await publish.provision(s, box, demo["ctx"], demo["customer"].id)
    out = FakeConnector({"customers": "acme"}, allow_writes=True)
    now = datetime.now(UTC)
    await pub.run_once(engines["app"], box, now=now, connector_factory=lambda t: out)
    events = list(out.delivered["acme"])               # a copy: the fake keeps appending to its own list
    allowed = {f.name for f in load().fields} | {e.name for e in load().ecs}
    for ev in events:
        assert not flat_keys(ev) - allowed, flat_keys(ev) - allowed
    profiles = {e["masterblaster"]["context"]["value"]: e["masterblaster"]["context"] for e in events
                if e["masterblaster"]["context"]["type"] == "asset_profile"}
    web = profiles["WEB-PRD-04.corp.local"]
    assert web["observed"]["role"] == "web_server" and web["observed"]["exposure"] == "public"
    assert "admin_bob@corp.local" in web["blast"]["unexpected"] and web["blast"]["excluded_count"] >= 1
    assert any(i.startswith("SYSTEM (") and "excluded: built-in account" in i for i in web["blast"]["items"])
    assert any(e["masterblaster"]["context"]["type"] == "identity_profile" for e in events)
    assert not any(e["masterblaster"]["context"]["value"] == "SYSTEM" for e in events
                   if e["masterblaster"]["context"]["type"] == "identity_profile")      # noise gets no profile

    quiet = await pub.run_once(engines["app"], box, now=now + timedelta(minutes=1), connector_factory=lambda t: out)
    assert quiet.reconciled[demo["customer"].name].queued == 0                       # nothing changed: nothing sent
    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.create_rule(s, demo["ctx"], demo["customer"].id, who_kind="identity",
                              who_value="admin_bob@corp.local",
                              target_kind="host", target_value="WEB-PRD-04.corp.local", reason="RDP admin")
    res = await pub.run_once(engines["app"], box, now=now + timedelta(minutes=2), connector_factory=lambda t: out)
    sent = [e["masterblaster"]["context"] for e in out.delivered["acme"][len(events):]]
    web2 = next(e for e in sent if e["type"] == "asset_profile" and e["value"] == "WEB-PRD-04.corp.local")
    assert "admin_bob@corp.local" not in web2.get("blast", {}).get("unexpected", [])
    assert res.reconciled[demo["customer"].name].queued >= 2                         # rule + changed profiles


def test_rules_render_for_both_siems():
    crit = detection.STARTER_RULES[0]
    kql = render_kql(crit["conditions"])
    assert 'masterblaster.context.type : "posture_change"' in kql and "masterblaster.context.expected : false" in kql
    es = ElasticConnector({"url": "http://es.test:9200"}).render_rules(detection.STARTER_RULES)
    assert {r["severity"] for r in es} >= {"critical", "high"} and all(r["type"] == "query" for r in es)
    assert es[0]["index"] == ["logs-masterblaster.context-*"] and es[0]["risk_score"] == 99
    sigma = render_sigma(detection.STARTER_RULES[4])
    assert "masterblaster.context.blast.unexpected|exists: true" in sigma and "level: high" in sigma
    sk = SekoiaConnector({"region": "USA1", "api_key": "x" * 16}).render_rules(detection.STARTER_RULES)
    assert sk[0]["sigma"].startswith('title: "MasterBlaster - critical unexpected posture change"')
    with pytest.raises(ProvisioningDisabled):
        ElasticConnector({"url": "http://es.test:9200", "kibana_url": "http://kb.test"}).apply_rules(None, es)


def test_sekoia_apply_creates_sigma_rules_when_writes_are_on():
    calls = []

    def handle(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path, req.content))
        if req.url.path.endswith("/alerts/types"):
            return httpx.Response(200, json={"items": [{"uuid": "alert-type-1"}]})
        if req.url.path.endswith("/rules-catalog/rules") and req.method == "GET":
            return httpx.Response(200, json={"items": [{"name": "MasterBlaster - Global Administrator assigned",
                                                        "uuid": "r-9"}], "total": 1})
        return httpx.Response(200, json={"uuid": "new"})
    c = SekoiaConnector({"region": "USA1", "api_key": "x" * 16, "parent_community": "parent-1"},
                        allow_writes=True, transport=httpx.MockTransport(handle))
    done = c.apply_rules(None, c.render_rules(detection.STARTER_RULES))
    assert len(done) == len(detection.STARTER_RULES)
    writes = [(m, p) for m, p, _ in calls if m in ("POST", "PUT")]
    assert any(m == "PUT" and p.endswith("/v1/sic/conf/rules-catalog/rules/r-9") for m, p in writes)  # updated
    assert sum(1 for m, p in writes if m == "POST") == len(detection.STARTER_RULES) - 1
    import json as _json
    body = _json.loads(next(b for m, p, b in calls if m == "POST"))
    assert body["type"] == "sigma" and body["alert_type_uuid"] == "alert-type-1"
    assert body["community_uuid"] == "parent-1"


def test_sekoia_switching_a_rule_off_disables_it_and_never_creates_it():
    calls = []

    def handle(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path, req.content))
        if req.url.path.endswith("/alerts/types"):
            return httpx.Response(200, json={"items": [{"uuid": "alert-type-1"}]})
        if req.url.path.endswith("/rules-catalog/rules") and req.method == "GET":
            return httpx.Response(200, json={"items": [{"name": detection.STARTER_RULES[0]["name"], "uuid": "r-1"}],
                                             "total": 1})
        return httpx.Response(200, json={"uuid": "new"})
    c = SekoiaConnector({"region": "USA1", "api_key": "x" * 16}, allow_writes=True,
                        transport=httpx.MockTransport(handle))
    arts = c.render_rules(detection.STARTER_RULES[:2])
    done = c.apply_rules(None, [{**arts[0], "enabled": False}, {**arts[1], "enabled": False}])
    assert done == [detection.STARTER_RULES[0]["name"]]                       # the absent one is not created
    import json as _json
    writes = [(m, p, _json.loads(b)) for m, p, b in calls if m in ("POST", "PUT")]
    assert [(m, p.rsplit("/", 1)[-1], b["enabled"]) for m, p, b in writes] == [("PUT", "r-1", False)]


async def test_rule_and_runbook_switches_are_saved_settings(engines, box, demo):
    from masterblaster.agents import service as agents_svc
    from masterblaster.api.main import create_app
    from masterblaster.core.tokens import create_token
    tid = demo["tenant"].id
    name = detection.STARTER_RULES[2]["name"]
    async with scoped_session(engines["app"], all_customers=True) as s:
        await publish.set_tenant_switches(s, demo["ctx"], tid, allow_writes=False)
        msg = await detection.set_starter_rule(s, box, demo["ctx"], tid, name, True)
        assert "writes are off" in msg                                          # saved, nothing written
        rb = await agents_svc.set_runbook(s, box, demo["ctx"], tid, "rule-7", True)
        assert "writes are off" in rb
        token = (await create_token(s, demo["ctx"], "t"))[1]
    app = create_app(engine=engines["app"], box=box, secret_key=secrets.token_urlsafe(32), cookie_secure=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test",
                                 headers={"Authorization": f"Bearer {token}"}) as c:
        states = (await c.get(f"/api/v1/admin/tenants/{tid}/settings/starter-rules")).json()
        assert states[name] is True and sum(states.values()) == 1               # everything else stays off
        assert (await c.get(f"/api/v1/admin/tenants/{tid}/settings/runbooks")).json() == {"rule-7": True}
        r = await c.put(f"/api/v1/admin/tenants/{tid}/settings/starter-rules", json={"name": "nope", "enabled": True})
        assert r.status_code == 422
    async with scoped_session(engines["app"], all_customers=True) as s:           # writes on: switching applies
        await publish.set_tenant_switches(s, demo["ctx"], tid, allow_writes=True)
    fake = FakeConnector({"customers": "acme"}, allow_writes=True)
    import masterblaster.correlate.rules as rules_mod
    original = rules_mod.connector_for
    rules_mod.connector_for = lambda tenant, box_: fake
    try:
        async with scoped_session(engines["app"], all_customers=True) as s:
            msg = await detection.set_starter_rule(s, box, demo["ctx"], tid, name, False)
            assert msg.startswith("Applied in the SIEM: 0 on")
            assert [a["enabled"] for a in fake.rules["*"]] == [False]
            msg = await detection.apply_saved(s, box, demo["ctx"], tid)
            assert len(fake.rules["*"]) == len(detection.STARTER_RULES)
    finally:
        rules_mod.connector_for = original


async def test_rules_api_refuses_apply_without_writes(engines, box, demo):
    from masterblaster.api.main import create_app
    from masterblaster.core.tokens import create_token
    async with scoped_session(engines["app"], all_customers=True) as s:
        await publish.set_tenant_switches(s, demo["ctx"], demo["tenant"].id, allow_writes=False)
        token = (await create_token(s, demo["ctx"], "t"))[1]
    app = create_app(engine=engines["app"], box=box, secret_key=secrets.token_urlsafe(32), cookie_secure=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test",
                                 headers={"Authorization": f"Bearer {token}"}) as c:
        preview = (await c.get(f"/api/v1/admin/tenants/{demo['tenant'].id}/rules")).json()
        assert len(preview["artifacts"]) == len(detection.STARTER_RULES)
        assert (await c.post(f"/api/v1/admin/tenants/{demo['tenant'].id}/rules/apply")).status_code == 409


# --- live: the rendered Elastic rule alerts on a simulated posture change ---------------------------------------------


@pytest.mark.elastic
async def test_live_elastic_rule_alerts_on_posture_change():
    url, password = os.environ.get("MB_TEST_ELASTIC_URL"), os.environ.get("MB_TEST_ELASTIC_PASSWORD")
    kibana = os.environ.get("MB_TEST_KIBANA_URL")
    if not (url and password and kibana):
        pytest.skip("MB_TEST_ELASTIC_URL / MB_TEST_ELASTIC_PASSWORD / MB_TEST_KIBANA_URL not set")
    run = uuid.uuid4().hex[:8]
    key = f"rule_{run}"
    es = ElasticConnector({"url": url, "username": "elastic", "password": password, "kibana_url": kibana,
                           "customers": key}, allow_writes=True)
    rule = {**detection.STARTER_RULES[0], "name": f"MasterBlaster test {run}", "interval": "1m",
            "lookback": "now-15m"}
    admin = httpx.Client(auth=("elastic", password), timeout=30, headers={"kbn-xsrf": "true"})
    try:
        assert es.apply_rules(None, es.render_rules([rule])) == [f"masterblaster-masterblaster-test-{run}"]
        customer = Customer(key, key)
        dest = es.apply(customer, es.plan(customer))
        now = datetime.now(UTC)
        record = Record(f"posture_change:{run}", "posture_change", "active", {
            "type": "posture_change", "subtype": "tier0_control_added", "value": "EVIL -> DC01",
            "summary": "tier0 control added: EVIL -> DC01", "guidance": "test", "expected": False,
            "severity_hint": "critical", "impact": ["object:tier0"], "match_keys": ["evil", "dc01"],
            "change": {"kind": "tier0_control_added", "subject": "EVIL", "object": "DC01", "source": "test",
                       "first_detected": now.isoformat(), "collection_complete": True}})
        event = to_event(record, CustomerInfo(uuid.uuid4(), key, key, None), version=1, sync_type="delta", now=now)
        assert len(es.publish(customer, dest, [event])) == 1
        found = None
        for _ in range(48):                                        # the rule runs every minute: wait up to 4 min
            r = admin.post(f"{url}/.alerts-security.alerts-default/_search", json={"query": {"bool": {"filter": [
                {"term": {"kibana.alert.rule.name": rule["name"]}}]}}})
            hits = r.json().get("hits", {}).get("hits", []) if r.status_code == 200 else []
            if hits:
                found = hits[0]["_source"]
                break
            time.sleep(5)
        assert found, "the rendered Elastic rule did not raise an alert"
        assert found["kibana.alert.severity"] == "critical"
        print(f"\n  live Elastic: rule '{rule['name']}' raised an alert (severity "
              f"{found['kibana.alert.severity']}, risk {found.get('kibana.alert.risk_score')})")
    finally:
        admin.delete(f"{kibana}/api/detection_engine/rules", params={
            "rule_id": f"masterblaster-masterblaster-test-{run}"})
        admin.delete(f"{url}/_data_stream/logs-masterblaster.context-{key}")
        keys = admin.get(f"{url}/_security/api_key", params={"owner": "true"}).json()
        ids = [k["id"] for k in keys.get("api_keys", []) if not k.get("invalidated") and key in k.get("name", "")]
        if ids:
            admin.request("DELETE", f"{url}/_security/api_key", json={"ids": ids})
