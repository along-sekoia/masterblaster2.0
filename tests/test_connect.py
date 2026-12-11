"""Adding a tenant = type + API endpoint + API key. Everything else is discovered (with reads only)."""
import re
import secrets
import uuid

import httpx
import pytest
from sqlalchemy import select

from masterblaster.connectors.elastic.connector import ElasticConnector
from masterblaster.connectors.sekoia.connector import SekoiaConnector, derive_intake_url
from masterblaster.core import admin
from masterblaster.core.access import context_for, create_user
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer, Tenant

SYSTEM = Actor.system("test")
PARENT, A, B = (str(uuid.uuid4()) for _ in range(3))


def communities(calls: list):
    def handle(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        if req.url.path.endswith("/v1/communities"):
            return httpx.Response(200, json={"total": 3, "items": [{"uuid": PARENT, "name": "MSSP parent"},
                                                                   {"uuid": A, "name": "Customer A"},
                                                                   {"uuid": B, "name": "Customer B"}]})
        if req.url.path.endswith(f"/{PARENT}/sub-communities"):
            return httpx.Response(200, json={"total": 2, "items": [{"uuid": A, "name": "Customer A"},
                                                                   {"uuid": B, "name": "Customer B"}]})
        if req.url.path.endswith("/sub-communities"):
            return httpx.Response(200, json={"total": 0, "items": []})
        return httpx.Response(404, json={})
    return httpx.MockTransport(handle)


def test_sekoia_needs_only_endpoint_and_key():
    calls = []
    c = SekoiaConnector({"api_url": "https://app.usa1.sekoia.io/api/", "api_key": secrets.token_hex(8)},
                        transport=communities(calls))
    assert (c.region, c.intake_url) == ("USA1", "https://intake.usa1.sekoia.io/api/v1/intake-http")
    customers = c.list_customers()
    assert sorted(s.name for s in customers) == ["Customer A", "Customer B"]          # the parent is not a customer
    assert {s.parent_external_id for s in customers} == {PARENT}
    assert c.parent_of_customers() == PARENT
    assert {m for m, _ in calls} == {"GET"}
    assert not any(p.endswith(f"/{A}/sub-communities") for _, p in calls[:4])      # known subs are not re-queried
    assert derive_intake_url("https://app.xyz9.sekoia.io/api") == "https://intake.xyz9.sekoia.io/api/v1/intake-http"
    legacy = SekoiaConnector({"region": "FRA2", "api_key": "k"})
    assert legacy.api_url == "https://app.fra2.sekoia.io/api"
    schema = {f.name: f for f in SekoiaConnector.settings_schema()}
    assert [n for n, f in schema.items() if not f.advanced and f.required] == ["api_url", "api_key"]
    assert not schema["context_interval_hours"].required and not schema["context_interval_hours"].advanced
    assert "https://app.usa1.sekoia.io/api" in schema["api_url"].options


@pytest.mark.elastic
def test_elastic_discovers_customers_from_telemetry():
    def handle(req: httpx.Request) -> httpx.Response:
        assert req.url.path.endswith("/_search")
        return httpx.Response(200, json={"aggregations": {"c": {"buckets": [
            {"key": "acme", "n": {"buckets": [{"key": "Acme Corp"}]}}, {"key": "globex", "n": {"buckets": []}},
            {"key": "masterblaster-internal", "n": {"buckets": []}}]}}})
    c = ElasticConnector({"url": "http://es.test:9200", "api_key": "k"}, transport=httpx.MockTransport(handle))
    assert [(s.external_id, s.name) for s in c.list_customers()] == [("acme", "Acme Corp"), ("globex", "globex")]
    schema = ElasticConnector.settings_schema()
    assert [f.name for f in schema if not f.advanced] == ["url", "api_key"]


@pytest.fixture
async def soc(engines):
    async with scoped_session(engines["app"], all_customers=True) as s:
        user = await create_user(s, SYSTEM, email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                 password=secrets.token_urlsafe(16), soc_role="admin")
    return user


async def test_connect_checks_the_key_and_lists_customers(engines, box, soc):
    ctx = await context_for(engines["app"], soc)
    calls = []
    sk = SekoiaConnector({"api_url": "https://app.usa1.sekoia.io/api", "api_key": "k"}, transport=communities(calls))
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant, synced = await admin.create_tenant(s, box, ctx, name="", siem_type="sekoia", connector=sk,
                                                   settings={"api_url": "https://app.usa1.sekoia.io/api",
                                                             "api_key": secrets.token_hex(8)})
        assert tenant.name == "Sekoia app.usa1.sekoia.io" and not tenant.allow_writes and not tenant.send_enabled
        assert tenant.settings["parent_community"] == PARENT and "api_key" not in tenant.settings
        assert sorted(synced.created) == ["Customer A", "Customer B"]
        assert {s_.name for s_ in (await s.scalars(select(Customer).where(Customer.tenant_id == tenant.id))).all()} == {
            "Customer A", "Customer B"}

    class Refused(SekoiaConnector):
        def list_customers(self):
            raise RuntimeError("HTTP 401: invalid API key")
    with pytest.raises(ValueError, match="Could not connect with this endpoint and key"):
        async with scoped_session(engines["app"], all_customers=True) as s:
            await admin.create_tenant(s, box, ctx, name="Bad", siem_type="sekoia",
                                      connector=Refused({"api_url": "https://app.usa1.sekoia.io/api"}),
                                      settings={"api_url": "https://app.usa1.sekoia.io/api", "api_key": "wrong"})
    async with scoped_session(engines["app"], all_customers=True) as s:
        assert await s.scalar(select(Tenant).where(Tenant.name == "Bad")) is None      # nothing saved


async def test_connect_form(engines, box, soc):
    from masterblaster.api.main import create_app
    from masterblaster.core.access import hash_password
    from masterblaster.core.models import AppUser
    pw = secrets.token_urlsafe(16)
    async with scoped_session(engines["app"], all_customers=True) as s:
        (await s.get(AppUser, soc.id)).password_hash = hash_password(pw)
    app = create_app(engine=engines["app"], box=box, secret_key=secrets.token_urlsafe(32), cookie_secure=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test") as c:
        page = await c.get("/login")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        await c.post("/login", data={"email": soc.email, "password": pw, "next": "/", "csrf": csrf})
        form = await c.get("/admin")
        assert 'data-siem="sekoia"' in form.text and "https://app.usa1.sekoia.io/api" in form.text
        assert "Advanced (optional)" in form.text and "Show its settings" not in form.text
        csrf = re.search(r'name="csrf" value="([^"]+)"', form.text).group(1)
        r = await c.post("/admin/tenants", data={"csrf": csrf, "siem_type": "fake", "customers": "x,y,z"})
        assert r.status_code == 303
        done = await c.get(r.headers["location"])
        assert "3 customer(s) found" in done.text


async def test_customers_page_picks_a_connection_and_groups_by_parent(engines, box, soc):
    from masterblaster.api.main import create_app
    from masterblaster.core import tenancy
    from masterblaster.core.access import hash_password
    from masterblaster.core.models import AppUser
    async with scoped_session(engines["app"], all_customers=True) as s:
        one = await tenancy.create_tenant(s, box, SYSTEM, name="Alpha SIEM", siem_type="fake",
                                          settings={"customers": "a1"})
        two = await tenancy.create_tenant(s, box, SYSTEM, name="Beta SIEM", siem_type="fake",
                                          settings={"customers": "b1"})
        for t, ext in ((one, "a1"), (two, "b1")):
            s.add(Customer(tenant_id=t.id, external_id=ext, name=f"Cust {ext}", parent_external_id="p-" + ext,
                        attributes={"parent_name": f"Parent of {ext}"}))
        partner = await tenancy.create_partner(s, SYSTEM, "MSP")
        await s.flush()
        sc = await s.scalar(select(Customer).where(Customer.external_id == "b1"))
        await tenancy.assign_customer(s, SYSTEM, sc, partner)
        pw = secrets.token_urlsafe(16)
        (await s.get(AppUser, soc.id)).password_hash = hash_password(pw)
        p_user = await create_user(s, SYSTEM, email=f"p-{uuid.uuid4().hex[:6]}@msp.example", password=pw,
                                   partner=partner, partner_role="partner_viewer")
    app = create_app(engine=engines["app"], box=box, secret_key=secrets.token_urlsafe(32), cookie_secure=False)

    def body(html: str) -> str:                     # the page itself, without the customer switcher (lists all)
        return html.split('<dialog class="switcher"')[0]

    async def login(c, email):
        page = await c.get("/login")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        await c.post("/login", data={"email": email, "password": pw, "next": "/", "csrf": csrf})

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test") as c:
        await login(c, soc.email)
        first = body((await c.get("/")).text)
        assert "Parent of a1 · 1 customer" in first and "Parent of b1 · 1 customer" in first   # tenants listed
        options = re.findall(r"<option [^>]*>([^<]+)</option>", first)
        assert not any(o.startswith("Alpha SIEM") for o in options)                     # tenants, not SIEMs
        assert "Cust a1" in first and "Cust b1" not in first                            # one at a time
        second = body((await c.get("/", params={"tenant": f"{two.id}:p-b1"})).text)
        assert "Cust b1" in second and "Cust a1" not in second and "via Beta SIEM (Fake)" in second
        assert "Cust b1" in (await c.get("/")).text                                       # the choice is remembered
        admin_page = body((await c.get("/admin")).text)
        assert "Cust b1" in admin_page and "Cust a1" not in admin_page                   # admin table follows it
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test") as c:
        await login(c, p_user.email)
        mine = body((await c.get("/", params={"tenant": f"{one.id}:p-a1"})).text)          # asks for another one
        assert "Parent of a1" not in mine and "Cust b1" in mine and "Cust a1" not in mine


async def test_admin_page_shows_the_schedule_and_runs_a_job_now(engines, box, soc):
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import update

    from masterblaster.api.main import create_app
    from masterblaster.core import tenancy
    from masterblaster.core.access import hash_password
    from masterblaster.core.models import AppUser, Customer
    from masterblaster.scheduler import service as sched
    from masterblaster.scheduler.models import ScheduledJob
    pw = secrets.token_urlsafe(16)
    async with scoped_session(engines["app"], all_customers=True) as s:
        (await s.get(AppUser, soc.id)).password_hash = hash_password(pw)
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name="Sched SIEM", siem_type="fake",
                                             settings={"customers": "s1"})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customer = await s.scalar(select(Customer).where(Customer.tenant_id == tenant.id))
        customer.collect_enabled = True
    await sched.sync_jobs(engines["app"])
    key = f"collect:{customer.id}"
    async with scoped_session(engines["app"], all_customers=True) as s:
        await s.execute(update(ScheduledJob).where(ScheduledJob.job_key == key)
                        .values(next_run_at=datetime.now(UTC) + timedelta(hours=5)))
    app = create_app(engine=engines["app"], box=box, secret_key=secrets.token_urlsafe(32), cookie_secure=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test") as c:
        page = await c.get("/login")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        await c.post("/login", data={"email": soc.email, "password": pw, "next": "/", "csrf": csrf})
        admin = await c.get("/admin", params={"tenant": f"{tenant.id}:"})
        assert 'id="schedule"' in admin.text and "Collection" in admin.text and "Run now" in admin.text
        csrf = re.search(r'name="csrf" value="([^"]+)"', admin.text).group(1)
        r = await c.post(f"/admin/jobs/{key}/run", data={"csrf": csrf})
        assert r.status_code == 303
    async with scoped_session(engines["app"], all_customers=True) as s:
        assert (await s.get(ScheduledJob, key)).next_run_at <= datetime.now(UTC)
