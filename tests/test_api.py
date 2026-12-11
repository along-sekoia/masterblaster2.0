"""Phase 3 REST API and web UI against a real PostgreSQL (skipped without MB_TEST_DATABASE_URL)."""
import re
import secrets

import httpx
import pytest
from sqlalchemy import select

from masterblaster.api.main import create_app
from masterblaster.core import entities, tenancy
from masterblaster.core.access import context_for, create_user
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer
from masterblaster.core.tokens import create_token

SYSTEM = Actor.system("test")
PW = {k: secrets.token_urlsafe(16) for k in ("soc", "admin", "ed", "ed2", "new", "wrong")}


@pytest.fixture
async def site(engines, box):
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name="T", siem_type="fake",
                                             settings={"customers": "a,b", "region": "eu", "api_key": "k" * 24})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        p1 = await tenancy.create_partner(s, SYSTEM, "P1")
        p2 = await tenancy.create_partner(s, SYSTEM, "P2")
        customers = {sc.external_id: sc for sc in (await s.scalars(select(Customer))).all()}
        await tenancy.assign_customer(s, SYSTEM, customers["a"], p1)
        await tenancy.assign_customer(s, SYSTEM, customers["b"], p2)
        soc = await create_user(s, SYSTEM, email="soc@example.com", password=PW["soc"], soc_role="editor")
        adm = await create_user(s, SYSTEM, email="admin@example.com", password=PW["admin"], soc_role="admin")
        ed = await create_user(s, SYSTEM, email="ed@p1.example", password=PW["ed"], partner=p1,
                               partner_role="partner_admin")
        await create_user(s, SYSTEM, email="ed@p2.example", password=PW["ed2"], partner=p2,
                          partner_role="partner_editor")
        host_a = (await entities.upsert(s, SYSTEM, customers["a"].id, "host", "fs01.a.local")).entity
        host_b = (await entities.upsert(s, SYSTEM, customers["b"].id, "host", "fs01.b.local")).entity
    toks = {}
    for name, user in (("soc", soc), ("admin", adm), ("ed", ed)):
        ctx = await context_for(engines["app"], user)
        async with scoped_session(engines["app"], all_customers=True) as s:
            toks[name] = (await create_token(s, ctx, "test"))[1]
    app = create_app(engine=engines["app"], box=box, secret_key=secrets.token_urlsafe(32), cookie_secure=False)
    transport = httpx.ASGITransport(app=app)
    return {"app": app, "transport": transport, "tokens": toks, "a": str(customers["a"].id),
            "b": str(customers["b"].id),
            "host_a": str(host_a.id), "host_b": str(host_b.id), "p1": str(p1.id)}


def client(site, token: str | None = None) -> httpx.AsyncClient:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.AsyncClient(transport=site["transport"], base_url="http://mb.test", headers=headers)


# --- REST ---------------------------------------------------------------------------------------------------------


async def test_api_requires_a_valid_token(site):
    async with client(site) as c:
        assert (await c.get("/api/v1/customers")).status_code == 401
    async with client(site, "mb2_not-a-real-token") as c:
        assert (await c.get("/api/v1/customers")).status_code == 401


async def test_partner_sees_only_its_customers_and_entities(site):
    async with client(site, site["tokens"]["ed"]) as c:
        customers = (await c.get("/api/v1/customers")).json()
        assert [s["id"] for s in customers] == [site["a"]]
        assert (await c.get(f"/api/v1/customers/{site['b']}/entities")).json() == []
        assert (await c.get(f"/api/v1/entities/host/{site['host_b']}")).status_code == 404
        r = await c.post(f"/api/v1/customers/{site['b']}/rules", json={"who_kind": "group", "who_value": "IT",
                                                                   "target_kind": "asset_role",
                                                                   "target_value": "server", "reason": "x"})
        assert r.status_code == 403
    async with client(site, site["tokens"]["soc"]) as c:
        assert len((await c.get("/api/v1/customers")).json()) == 2


async def test_label_approval_flow_over_rest(site):
    async with client(site, site["tokens"]["ed"]) as c:
        r = await c.patch(f"/api/v1/entities/host/{site['host_a']}/labels",
                          json={"labels": {"criticality": "tier0", "asset_role": "domain_controller"},
                                "reason": "it is the DC"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["applied"] == {"asset_role": "domain_controller"}
        req_id = body["pending_approval"]["id"]
        assert (await c.post(f"/api/v1/approvals/{req_id}", json={"approve": True})).status_code == 403
        bad = await c.patch(f"/api/v1/entities/host/{site['host_a']}/labels", json={"labels": {"trust": "approved"}})
        assert bad.status_code == 422
    async with client(site, site["tokens"]["soc"]) as c:
        assert [r["id"] for r in (await c.get("/api/v1/approvals")).json()] == [req_id]
        assert (await c.post(f"/api/v1/approvals/{req_id}", json={"approve": True})).status_code == 200
        detail = (await c.get(f"/api/v1/entities/host/{site['host_a']}")).json()
        assert detail["labels"]["criticality"] == "tier0" and detail["effective_criticality"] == "tier0"
        assert {"type": "fqdn", "value": "fs01.a.local"} in detail["aliases"]


async def test_rules_context_and_entities_over_rest(site):
    async with client(site, site["tokens"]["ed"]) as c:
        r = await c.post(f"/api/v1/customers/{site['a']}/entities", json={"type": "identity",
                                                                          "value": "jdoe@a.example"})
        assert r.status_code == 201 and r.json()["created"]
        r = await c.post(f"/api/v1/customers/{site['a']}/rules",
                         json={"who_kind": "identity", "who_value": "jdoe@a.example", "target_kind": "host",
                               "target_value": "fs01.a.local", "how": ["remote_interactive"], "reason": "admin"})
        assert r.status_code == 201, r.text
        rule_id = r.json()["id"]
        r = await c.post(f"/api/v1/customers/{site['a']}/context",
                         json={"kind": "travel", "title": "Trip", "valid_until": "2099-01-01T00:00:00Z",
                               "entities": [{"type": "identity", "value": "jdoe@a.example"}], "countries": ["fr"]})
        assert r.status_code == 201 and r.json()["state"] == "active" and r.json()["countries"] == ["FR"]
        assert (await c.post(f"/api/v1/customers/{site['a']}/context", json={"kind": "travel", "title": "x"})
                ).status_code == 422
        found = (await c.get(f"/api/v1/customers/{site['a']}/entities", params={"type": "identity",
                                                                                "q": "jdoe"})).json()
        assert [e["display_name"] for e in found] == ["jdoe@a.example"]
        deleted = (await c.delete(f"/api/v1/rules/{rule_id}")).json()
        assert deleted["deleted"] is False and deleted["pending_approval"]["action"] == "delete_rule"


async def test_tokens_and_partner_admin_users(site):
    async with client(site, site["tokens"]["ed"]) as c:
        made = (await c.post("/api/v1/tokens", json={"name": "script"})).json()
        assert made["token"].startswith("mb2_")
        listed = (await c.get("/api/v1/tokens")).json()
        assert "token" not in listed[0] and {t["name"] for t in listed} == {"test", "script"}
        assert (await c.delete(f"/api/v1/tokens/{made['id']}")).status_code == 200
        r = await c.post("/api/v1/admin/users", json={"email": "new@p1.example", "password": PW["new"],
                                                      "role": "partner_editor"})
        assert r.status_code == 201 and r.json()["partner_id"] == site["p1"]
        r = await c.post("/api/v1/admin/users", json={"email": "evil@p1.example", "password": PW["new"],
                                                      "role": "admin"})
        assert r.status_code == 403
        assert {u["email"] for u in (await c.get("/api/v1/admin/users")).json()} == {"ed@p1.example",
                                                                                   "new@p1.example"}
        assert (await c.get("/api/v1/admin/tenants")).status_code == 403
    async with client(site, made["token"]) as c:
        assert (await c.get("/api/v1/me")).status_code == 401           # revoked


async def test_soc_admin_manages_partners_and_customers(site):
    async with client(site, site["tokens"]["admin"]) as c:
        p = (await c.post("/api/v1/admin/partners", json={"name": "P3"})).json()
        r = await c.patch(f"/api/v1/admin/customers/{site['b']}", json={"partner_id": p["id"], "enabled": True})
        assert r.status_code == 200 and r.json()["enabled"] is True and r.json()["partner_id"] == p["id"]
        tenants = (await c.get("/api/v1/admin/tenants")).json()
        assert tenants[0]["allow_writes"] is False and "api_key" not in tenants[0]["settings"]
        sync = (await c.post(f"/api/v1/admin/tenants/{tenants[0]['id']}/sync")).json()
        assert sync["unchanged"] == 2
    async with client(site, site["tokens"]["soc"]) as c:            # SOC editor is not an admin
        assert (await c.post("/api/v1/admin/partners", json={"name": "P4"})).status_code == 403


# --- web UI -------------------------------------------------------------------------------------------------------


def _csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


async def _login(c: httpx.AsyncClient, email: str, password: str) -> httpx.Response:
    page = await c.get("/login")
    return await c.post("/login", data={"email": email, "password": password, "next": "/",
                                        "csrf": _csrf(page.text)})


async def test_ui_login_csrf_and_partner_view(site):
    async with client(site) as c:
        r = await c.get("/")
        assert r.status_code == 303 and r.headers["location"].startswith("/login")
        bad = await _login(c, "ed@p1.example", PW["wrong"])
        assert bad.headers["location"].startswith("/login")
        assert (await _login(c, "ed@p1.example", PW["ed"])).headers["location"] == "/"
        home = await c.get("/")
        assert home.status_code == 200 and site["a"] in home.text and site["b"] not in home.text
        assert (await c.get(f"/customers/{site['b']}")).status_code == 404
        page = await c.get(f"/entities/host/{site['host_a']}")
        assert page.status_code == 200 and "fs01.a.local" in page.text
        token = _csrf(page.text)
        no_csrf = await c.post(f"/entities/host/{site['host_a']}/labels", data={"asset_role": "server"})
        assert no_csrf.status_code == 303                               # refused: back with an error
        assert "form expired or invalid" in (await c.get(no_csrf.headers["location"])).text
        assert "server" not in (await c.get(f"/customers/{site['a']}", params={"tab": "host"})).text
        saved = await c.post(f"/entities/host/{site['host_a']}/labels",
                             data={"csrf": token, "asset_role": "server", "criticality": "critical",
                                   "sensitivity": ["regulated_pii", "confidential"]})
        assert saved.status_code == 303
        page = await c.get(f"/entities/host/{site['host_a']}")
        assert "Waiting for SOC approval" in page.text and "needs SOC approval" in page.text
        r = await c.post(f"/customers/{site['a']}/rules", data={"csrf": token, "who_kind": "group", "who_value": "IT",
                                                             "target_kind": "asset_role", "target_value": "bogus",
                                                             "reason": "x"},
                         headers={"referer": f"http://mb.test/customers/{site['a']}?tab=rules"})
        assert r.status_code == 303 and r.headers["location"] == f"/customers/{site['a']}?tab=rules"
        assert "asset role must be one of" in (await c.get(r.headers["location"])).text
        for tab in ("host", "identity", "application", "rules", "context"):
            assert (await c.get(f"/customers/{site['a']}", params={"tab": tab})).status_code == 200
        approvals = await c.get("/approvals")
        assert approvals.status_code == 200
        assert f"/customers/{site['a']}?tab=host" in approvals.text     # the menu keeps the customer last worked on
        assert f"/customers/{site['b']}" not in approvals.text          # and the switcher lists only the user's own
        assert (await c.get("/admin")).status_code == 200            # partner admin: own users only


async def test_ui_soc_approves_and_admin_pages(site):
    async with client(site) as c:
        await _login(c, "ed@p1.example", PW["ed"])
        page = await c.get(f"/entities/host/{site['host_a']}")
        await c.post(f"/entities/host/{site['host_a']}/labels", data={"csrf": _csrf(page.text),
                                                                       "criticality": "tier0"})
    async with client(site) as c:
        await _login(c, "admin@example.com", PW["admin"])
        page = await c.get("/approvals")
        req_id = re.search(r'action="/approvals/([0-9a-f-]{36})"', page.text).group(1)
        r = await c.post(f"/approvals/{req_id}", data={"csrf": _csrf(page.text), "decision": "approve"})
        assert r.status_code == 303
        assert "tier0" in (await c.get(f"/entities/host/{site['host_a']}")).text
        admin_page = await c.get("/admin", params={"siem_type": "fake"})
        assert admin_page.status_code == 200 and "Sync customers" in admin_page.text
        tokens_page = await c.get("/tokens")
        r = await c.post("/tokens", data={"csrf": _csrf(tokens_page.text), "name": "ui"})
        shown = (await c.get(r.headers["location"])).text
        assert "shown only once" in shown and "mb2_" in shown
        assert "shown only once" not in (await c.get("/tokens")).text
        out = await c.post("/logout", data={"csrf": _csrf(shown)})
        assert out.headers["location"] == "/login"
        assert (await c.get("/")).status_code == 303


async def test_publishing_controls(site):
    async with client(site, site["tokens"]["admin"]) as c:
        tenant = (await c.get("/api/v1/admin/tenants")).json()[0]
        st = (await c.get(f"/api/v1/admin/customers/{site['a']}/publishing")).json()
        assert st["sending"] is False and "no destination provisioned" in st["blockers"]
        plan = (await c.get(f"/api/v1/admin/customers/{site['a']}/publishing/plan")).json()
        assert plan["ready"] is False
        refused = await c.post(f"/api/v1/admin/customers/{site['a']}/publishing/provision")
        assert refused.status_code == 409                                # platform writes are off
        on = await c.patch(f"/api/v1/admin/tenants/{tenant['id']}", json={"allow_writes": True, "send_enabled": True})
        assert on.json() == {"id": tenant["id"], "allow_writes": True, "send_enabled": True}
        assert (await c.post(f"/api/v1/admin/customers/{site['a']}/publishing/provision")).status_code == 200
        await c.patch(f"/api/v1/admin/customers/{site['a']}", json={"enabled": True})
        st = (await c.get(f"/api/v1/admin/customers/{site['a']}/publishing")).json()
        assert st["sending"] is True and st["destination"]["has_key"] is True
        preview = (await c.get(f"/api/v1/admin/customers/{site['a']}/publishing/preview")).json()
        assert [e["masterblaster"]["context"]["type"] for e in preview] == ["digest"]
        snap = (await c.post(f"/api/v1/admin/customers/{site['a']}/publishing/snapshot")).json()
        assert snap["snapshot_id"]
        assert (await c.get(f"/api/v1/admin/customers/{site['a']}/publishing")).json()["pending"] == 2
    async with client(site, site["tokens"]["soc"]) as c:                # SOC editor: not an admin
        assert (await c.get(f"/api/v1/admin/customers/{site['a']}/publishing")).status_code == 403
    async with client(site) as c:
        await _login(c, "admin@example.com", PW["admin"])
        page = await c.get(f"/admin/publish/{site['a']}", params={"preview": 1})
        assert page.status_code == 200 and "Sending." in page.text and "digest" in page.text
        admin_page = await c.get("/admin")
        assert "/switches" in admin_page.text and f"/admin/publish/{site['a']}" in admin_page.text
