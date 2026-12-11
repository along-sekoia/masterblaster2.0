"""Phase 5 Machine Derived: same input as MasterBlaster 1.x -> same facts; Elastic mapping round trip; live Elastic.

The reference fold below restates 1.x's aggregation contract (SPEC SS5/SS7: group per fact key, first_seen = min,
last_seen = max, counts add, logon-type bits OR, fidelity, ephemeral/outbound filtering) directly over 1.x's own
sample telemetry, keyed by 1.x's ids (EDR agent id, account string). The database must hold exactly those facts.
"""
import json
import os
import uuid
from datetime import UTC, datetime
from importlib import resources

import httpx
import pytest
from sqlalchemy import select

from masterblaster.connectors.base import CanonicalStream, Customer
from masterblaster.connectors.elastic import telemetry as es_tel
from masterblaster.connectors.elastic.connector import ElasticConnector
from masterblaster.connectors.fake.connector import FakeConnector
from masterblaster.core import tenancy
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Alias, Host, Identity
from masterblaster.core.models import Customer as CustomerRow
from masterblaster.machine import collect
from masterblaster.machine.canonical import NormalizedBatch
from masterblaster.machine.models import (
    HostAuthEdge,
    HostFact,
    HostListener,
    HostProcessSeen,
    HostUserSeen,
    IdentityAsnSeen,
    IdentityAuthMethod,
    IdentityFact,
    IdentityPlatformSeen,
    IdentityUaSeen,
    TelemetryWatermark,
)
from masterblaster.machine.normalize import (
    is_ephemeral_port,
    is_private_address,
    normalize_path,
    parse_user_agent,
    process_fidelity,
)
from masterblaster.machine.telemetry import append_record, append_signin_record, parse_ts

SYSTEM = Actor.system("test")
STREAM_OF = {"process": CanonicalStream.PROCESS_START, "netconn": CanonicalStream.NETWORK_CONNECTION,
             "auth": CanonicalStream.AUTHENTICATION}


def sample(name: str) -> list[dict]:
    text = resources.files("masterblaster.machine").joinpath(f"demo_data/{name}").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


EDR = sample("edr_events.jsonl")
SIGNINS = sample("entra_signins.jsonl")
ROLES = [{**r, "type": "role"} for r in sample("entra_roles.jsonl")]
GRANTS = [{**r, "type": "oauth_grant"} for r in sample("entra_oauth_grants.jsonl")]


# --- mapping (no database) -----------------------------------------------------------------------------------------


def _fold(records, signin=False):
    batch = NormalizedBatch()
    for r in records:
        (append_signin_record if signin else append_record)(batch, r)
    return batch


@pytest.mark.elastic
def test_elastic_documents_round_trip_losslessly():
    hostnames = {r["host_id"]: r["hostname"] for r in EDR if "host_id" in r}
    edr_back, signin_back = [], []
    for rec in EDR + SIGNINS:
        stream, doc = es_tel.to_document(rec, "acme", hostnames=hostnames)
        doc = json.loads(json.dumps(doc))                      # what Elasticsearch stores and returns
        back = es_tel.to_record(stream, doc)
        (signin_back if stream == CanonicalStream.SIGN_IN else edr_back).append(back)
    assert _fold(edr_back) == _fold(EDR)
    assert _fold(signin_back, signin=True) == _fold(SIGNINS, signin=True)


def test_real_integration_shapes_are_read():
    win = {"@timestamp": "2026-01-01T00:00:00Z", "event": {"category": ["authentication"], "outcome": "success"},
           "host": {"name": "dc01.corp.example"}, "user": {"name": "jdoe", "domain": "CORP"},
           "winlog": {"logon": {"type": "RemoteInteractive"}}, "source": {"domain": "WKS-01"}}
    rec = es_tel.to_record(CanonicalStream.AUTHENTICATION, win)
    assert (rec["account"], rec["logon_type"], rec["source_host_id"]) == ("CORP\\jdoe", 10, "WKS-01")
    azure = {"@timestamp": "2026-01-01T00:00:00Z", "event": {"dataset": "azure.signinlogs"},
             "azure": {"signinlogs": {"category": "NonInteractiveUserSignInLogs", "properties": {
                 "user_principal_name": "jdoe@corp.example", "app_id": "a1", "client_app_used": "Browser"}}},
             "source": {"ip": "198.51.100.1", "as": {"number": 64500}, "geo": {"country_iso_code": "FR"}}}
    rec = es_tel.to_record(CanonicalStream.SIGN_IN, azure)
    assert (rec["stream"], rec["asn"], rec["country"], rec["platform"]) == ("non_interactive", "AS64500", "FR",
                                                                            "entra_id")
    assert es_tel.to_record(CanonicalStream.PROCESS_START, {"@timestamp": "x"}) is None


# --- reference fold of 1.x semantics -------------------------------------------------------------------------------


def reference():
    procs, listeners, pairs, edges = {}, {}, {}, {}
    for r in EDR:
        ts = parse_ts(r["timestamp"])
        if r["type"] == "process":
            parent = normalize_path(r["parent_path"]) if r.get("parent_path") else None
            fid, pkey = process_fidelity(parent)
            k = (r["host_id"], normalize_path(r["image_path"]), pkey)
            row = procs.setdefault(k, [ts, ts, 0, fid])
            row[0], row[1], row[2] = min(row[0], ts), max(row[1], ts), row[2] + 1
        elif r["type"] == "netconn" and r["direction"] == "inbound" and not is_ephemeral_port(int(r["local_port"])):
            k = (r["host_id"], r["local_addr"], int(r["local_port"]), r.get("owning_process") or "<unknown>")
            row = listeners.setdefault(k, [ts, ts, False])
            row[0], row[1] = min(row[0], ts), max(row[1], ts)
            row[2] = row[2] or not is_private_address(r["remote_addr"])
        elif r["type"] == "auth" and r.get("result", "success") == "success":
            bit = 1 << int(r["logon_type"]) if r.get("logon_type") is not None else 0
            row = pairs.setdefault((r["dest_host_id"], r["account"]), [ts, ts, 0, 0])
            row[0], row[1], row[2], row[3] = min(row[0], ts), max(row[1], ts), row[2] | bit, row[3] + 1
            if r.get("source_host_id"):
                e = edges.setdefault((r["dest_host_id"], r["account"], r["source_host_id"]), [ts, ts, 0])
                e[0], e[1], e[2] = min(e[0], ts), max(e[1], ts), e[2] + 1
    platform, asn, ua, methods = {}, {}, {}, {}
    for r in SIGNINS:
        ts, who = parse_ts(r["timestamp"]), r["identity_alias"].lower()
        row = platform.setdefault((who, r.get("platform", "entra_id")), [ts, ts, 0])
        row[0], row[1], row[2] = min(row[0], ts), max(row[1], ts), row[2] + 1
        if r.get("asn") or r.get("country"):
            row = asn.setdefault((who, r.get("asn") or "unknown"), [ts, ts, 0])
            row[0], row[1], row[2] = min(row[0], ts), max(row[1], ts), row[2] + 1
        row = ua.setdefault((who, *parse_user_agent(r.get("user_agent"))), [ts, ts, 0])
        row[0], row[1], row[2] = min(row[0], ts), max(row[1], ts), row[2] + 1
        # 2.0: a sign-in's MFA method is not kept (it stays in the SIEM): no "methods used" from sign-ins
    return {"procs": procs, "listeners": listeners, "pairs": pairs, "edges": edges, "platform": platform,
            "asn": asn, "ua": ua, "methods": methods}


async def facts(engine, customer_id):
    """The scope's facts re-keyed by 1.x ids (EDR agent id, account string as spelled) for comparison."""
    async with scoped_session(engine, customer_ids=[customer_id]) as s:
        sensor = {a.entity_id: a.value_norm for a in (await s.scalars(select(Alias).where(
            Alias.alias_type == "sensor_id"))).all()}
        canon = {i.id: i.canonical_id for i in (await s.scalars(select(Identity))).all()}
        out = {"procs": {}, "listeners": {}, "pairs": {}, "edges": {}, "platform": {}, "asn": {}, "ua": {},
               "methods": {}}
        for p in (await s.scalars(select(HostProcessSeen))).all():
            out["procs"][(sensor[p.host_id], p.normalized_path, p.parent_path)] = [p.first_seen, p.last_seen,
                                                                                   p.exec_count, p.fidelity]
        for li in (await s.scalars(select(HostListener))).all():
            out["listeners"][(sensor[li.host_id], li.bind_addr, li.port, li.process)] = [li.first_seen, li.last_seen,
                                                                                         li.external_peer_seen]
        for u in (await s.scalars(select(HostUserSeen))).all():
            out["pairs"][(sensor[u.host_id], u.account)] = [u.first_seen, u.last_seen, u.logon_types, u.event_count]
        accounts = {(u.host_id, u.identity_id): u.account for u in (await s.scalars(select(HostUserSeen))).all()}
        for e in (await s.scalars(select(HostAuthEdge))).all():
            out["edges"][(sensor[e.dest_host_id], accounts[(e.dest_host_id, e.identity_id)],
                          sensor[e.source_host_id])] = [e.first_seen, e.last_seen, e.count]
        for model, key, cols in ((IdentityPlatformSeen, "platform", ("platform",)),
                                 (IdentityAsnSeen, "asn", ("asn",)), (IdentityUaSeen, "ua", ("ua_family", "ua_major"))):
            for row in (await s.scalars(select(model))).all():
                out[key][(canon[row.identity_id], *(getattr(row, c) for c in cols))] = [row.first_seen, row.last_seen,
                                                                                        row.count]
        for m in (await s.scalars(select(IdentityAuthMethod))).all():
            out["methods"][(canon[m.identity_id], m.method)] = [m.first_seen, m.last_seen]
    return out


async def _customer(engines, box, key="acme"):
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"T-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                             settings={"customers": key})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customer = await s.scalar(select(CustomerRow).where(CustomerRow.tenant_id == tenant.id))
        customer.collect_enabled = True
    return tenant, customer


def _load_fake(fake: FakeConnector, key: str) -> None:
    """Like a SIEM search: each stream oldest first (1.x never moves first_seen back on a later page)."""
    cs = Customer(key, key)
    for r in sorted(EDR, key=lambda x: parse_ts(x["timestamp"])):
        fake.add_telemetry(cs, STREAM_OF[r["type"]], [r])
    fake.add_telemetry(cs, CanonicalStream.SIGN_IN, sorted(SIGNINS, key=lambda x: parse_ts(x["timestamp"])))
    fake.add_telemetry(cs, CanonicalStream.DIRECTORY_CHANGE, ROLES + GRANTS)


async def test_same_input_same_facts_as_v1(engines, box, monkeypatch):
    monkeypatch.setattr(collect, "PAGE_SIZE", 97)              # many pages: cursors and watermarks are exercised
    _, customer = await _customer(engines, box)
    fake = FakeConnector({"customers": "acme"})
    _load_fake(fake, "acme")
    res = await collect.collect_customer(engines["app"], fake, customer, max_pages=1000)
    assert not res.errors, res.errors
    assert res.records == {"process_start": 590, "network_connection": 280, "authentication": 464,
                           "sign_in": 1177, "directory_change": 5}
    got, want = await facts(engines["app"], customer.id), reference()
    for key in want:
        assert got[key] == want[key], f"{key} differs from 1.x"

    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        roles = {h.display_name: f for h, f in (await s.execute(
            select(Host, HostFact).join(HostFact, HostFact.host_id == Host.id))).all()}
        assert roles["DC-01.corp.local"].derived_role == "domain_controller"
        assert roles["WEB-PRD-04.corp.local"].derived_role == "web_server"
        assert roles["WEB-PRD-04.corp.local"].exposure == "public"
        assert "public_facing" in roles["WEB-PRD-04.corp.local"].importance_components
        assert any(c.endswith("_admin_accounts") for f in roles.values() for c in f.importance_components)
        assert roles["WEB-PRD-04.corp.local"].summary.startswith("WEB-PRD-04.corp.local is a web server")
        bob = await s.scalar(select(IdentityFact).where(IdentityFact.upn == "admin_bob@corp.local"))
        assert bob.privileged and bob.owns_app_reg and "privileged directory role" in bob.summary
        assert len({h.id for h in (await s.scalars(select(Host))).all()}) == 12      # one entity per machine

    again = await collect.collect_customer(engines["app"], fake, customer)               # watermark: nothing re-read
    assert sum(again.records.values()) == 0
    assert await facts(engines["app"], customer.id) == got


async def test_collector_records_errors_and_isolates_customers(engines, box):
    _, customer = await _customer(engines, box, key="other")

    class Broken(FakeConnector):
        def fetch(self, *a, **k):
            raise RuntimeError("SIEM search failed")

    res = await collect.collect_customer(engines["app"], Broken({"customers": "other"}), customer)
    assert len(res.errors) == 5 and "SIEM search failed" in res.errors[0]
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        wm = [w for w in (await s.scalars(select(TelemetryWatermark))).all() if w.stream != "alert"]   # streams
        assert len(wm) == 5 and all("SIEM search failed" in w.last_error for w in wm)
    async with scoped_session(engines["app"], customer_ids=[]) as s:                    # other partners see nothing
        assert (await s.scalars(select(TelemetryWatermark))).all() == []


# --- live: 1.x sample -> Elastic (integration-shaped ECS) -> MasterBlaster facts --------------------------------------


@pytest.mark.elastic
async def test_live_elastic_collection_matches_v1(engines, box):
    url, password = os.environ.get("MB_TEST_ELASTIC_URL"), os.environ.get("MB_TEST_ELASTIC_PASSWORD")
    if not url or not password:
        pytest.skip("MB_TEST_ELASTIC_URL / MB_TEST_ELASTIC_PASSWORD not set (live Elastic tests skipped)")
    run = uuid.uuid4().hex[:8]
    key, namespace = f"mbt{run}", f"mbdemo{run}"
    settings = {"url": url, "username": "elastic", "password": password, "customers": key,
                "telemetry_index": f"logs-*-{namespace}"}
    try:
        es = ElasticConnector(settings, allow_writes=True)
        assert es.load_demo_telemetry(Customer(key, key), EDR + SIGNINS, namespace) == len(EDR) + len(SIGNINS)
        async with scoped_session(engines["app"], all_customers=True) as s:
            tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"E-{run}", siem_type="elastic",
                                                 settings=settings)
            await tenancy.sync_customers(s, box, SYSTEM, tenant)
            customer = await s.scalar(select(CustomerRow).where(CustomerRow.tenant_id == tenant.id))
        reader = ElasticConnector(settings)                                      # reads need no write access
        res = await collect.collect_customer(engines["app"], reader, customer, until=datetime.now(UTC))
        assert not res.errors, res.errors
        assert res.records["process_start"] == 590 and res.records["sign_in"] == 1177
        got, want = await facts(engines["app"], customer.id), reference()
        for k in want:
            assert got[k] == want[k], f"{k} differs from 1.x"
    finally:
        httpx.delete(f"{url}/_data_stream/logs-*-{namespace}", auth=("elastic", password), timeout=30)



async def test_observed_api_and_entity_page(engines, box):
    """REST + UI over the 1.x sample: context, blast radius, and partner isolation."""
    import secrets as _secrets

    from masterblaster.api.main import create_app
    from masterblaster.core.access import context_for, create_user
    from masterblaster.core.tokens import create_token

    _, customer = await _customer(engines, box, key="acme")
    fake = FakeConnector({"customers": "acme"})
    _load_fake(fake, "acme")
    await collect.collect_customer(engines["app"], fake, customer, max_pages=1000)
    async with scoped_session(engines["app"], all_customers=True) as s:
        soc = await create_user(s, SYSTEM, email="soc-m@example.com", password=_secrets.token_urlsafe(16),
                                soc_role="viewer")
        other = await tenancy.create_partner(s, SYSTEM, "Other MSP")
        outsider = await create_user(s, SYSTEM, email="p@other.example", password=_secrets.token_urlsafe(16),
                                     partner=other, partner_role="partner_viewer")
        web = await s.scalar(select(Host).where(Host.display_name == "WEB-PRD-04.corp.local"))
        bob = await s.scalar(select(IdentityFact).where(IdentityFact.upn == "admin_bob@corp.local"))
    tokens = {}
    for name, user in (("soc", soc), ("outsider", outsider)):
        ctx = await context_for(engines["app"], user)
        async with scoped_session(engines["app"], all_customers=True) as s:
            tokens[name] = (await create_token(s, ctx, "t"))[1]
    app = create_app(engine=engines["app"], box=box, secret_key=_secrets.token_urlsafe(32), cookie_secure=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://mb.test",
                                 headers={"Authorization": f"Bearer {tokens['soc']}"}) as c:
        ctx = (await c.get(f"/api/v1/entities/host/{web.id}/observed", params={"window": 3650})).json()
        assert ctx["known"] and ctx["derived_role"] == "web_server" and ctx["exposure"] == "public"
        assert ctx["label"] == "observed access, 3650d window"
        assert any(li["port"] == 443 and li["external_peer_seen"] for li in ctx["listeners"])
        assert "w3wp.exe" in ctx["observed_applications"] and ctx["accounts"]
        ident = (await c.get(f"/api/v1/entities/identity/{bob.identity_id}/observed",
                             params={"window": 3650})).json()
        assert ident["assigned"]["privileged"] and ident["observed"]["n"] > 0
        blast = (await c.get(f"/api/v1/blast/host/{web.id}", params={"window": 3650})).json()
        counted = [a for a in blast["accounts"] if not a["excluded"]]
        assert any(a["excluded"] == "built-in account" for a in blast["accounts"])       # SYSTEM: listed, not counted
        assert blast["summary"].startswith(f"{len(counted)} account(s) seen here (1 more excluded as noise)")
        recent = (await c.get(f"/api/v1/entities/host/{web.id}/observed", params={"window": 1})).json()
        assert recent["accounts"] == []                    # the sample is months old: the window is honoured
    async with httpx.AsyncClient(transport=transport, base_url="http://mb.test",
                                 headers={"Authorization": f"Bearer {tokens['outsider']}"}) as c:
        assert (await c.get(f"/api/v1/entities/host/{web.id}/observed")).status_code == 404
        assert (await c.get(f"/api/v1/blast/host/{web.id}")).status_code == 404


async def test_hosts_link_to_accounts_without_logon_events(engines, box):
    """2.0: a process run by a user, or an Entra sign-in from a named device, links host and account; the Windows
    form (DOMAIN backslash user) and the Entra form (user@domain) of one person land on one identity."""
    from masterblaster.machine.aggregate import aggregate_batch
    from masterblaster.machine.canonical import ProcessEvent, SignInEvent
    from masterblaster.machine.models import HostUserSeen
    customer_id = (await _customer(engines, box, "bridge"))[1].id
    ts = datetime(2026, 9, 1, tzinfo=UTC)
    bs = chr(92)                                                                    # the Windows separator

    def signin(upn, device, name):
        return SignInEvent(identity_alias=upn, identity_alias_type="upn", platform="entra_id", stream="interactive",
                           timestamp=ts, ip_address=None, asn=None, asn_type=None, country=None, user_agent=None,
                           client_app_type=None, app_id=None, app_name=None, device_id=None, mfa_satisfied=True,
                           mfa_method=None, mfa_fresh_challenge=None, conditional_access_applied=None,
                           device_name=device, display_name=name)

    def proc(host, account):
        return ProcessEvent(host_id=f"agent-{host}", hostname=host, image_path=f"c:{bs}windows{bs}notepad.exe",
                            parent_path=None, command_line=None, user=None, hash=None, timestamp=ts, account=account)
    first = NormalizedBatch(signin_events=[signin("sam.taylor@example.com", "laptop-0042", "Sam Taylor"),
                                           signin("alex@a.example", None, None), signin("alex@b.example", None, None)])
    second = NormalizedBatch(process_events=[proc("laptop-0042", f"EXAMPLE{bs}sam.taylor"),
                                             proc("laptop-0042", f"NT AUTHORITY{bs}SYSTEM"),
                                             proc("laptop-0099", f"EXAMPLE{bs}alex")])      # two alex@: ambiguous
    async with scoped_session(engines["app"], customer_ids=[customer_id]) as s:
        await aggregate_batch(s, customer_id, first)
    async with scoped_session(engines["app"], customer_ids=[customer_id]) as s:     # known by UPN + bare username
        from masterblaster.core import entities as ent
        robin = (await ent.upsert(s, SYSTEM, customer_id, "identity", "robin@example.com",
                                  extra_values=["robin"])).entity
    second.process_events.append(proc("laptop-0077", f"EXAMPLE{bs}robin"))
    async with scoped_session(engines["app"], customer_ids=[customer_id]) as s:
        await aggregate_batch(s, customer_id, second)
        owners = set((await s.scalars(select(Alias.entity_id).where(Alias.value_norm.like("%robin%")))).all())
        assert owners == {robin.id}                                              # no second identity
    async with scoped_session(engines["app"], customer_ids=[customer_id]) as s:
        sam = await s.scalar(select(Identity).where(Identity.display_name == "Sam Taylor"))
        assert sam is not None                                                    # real name, not the UPN
        aliases = set((await s.scalars(select(Alias.value_norm).where(Alias.entity_id == sam.id))).all())
        assert {"sam.taylor@example.com", f"example{bs}sam.taylor"} <= aliases  # one person, both forms
        host = await s.scalar(select(Host).where(Host.display_name == "laptop-0042"))
        seen = (await s.scalars(select(HostUserSeen).where(HostUserSeen.host_id == host.id))).all()
        assert [x.identity_id for x in seen] == [sam.id] and seen[0].event_count == 2   # sign-in + process
        alex = (await s.scalars(select(Alias.entity_id).where(Alias.value_norm == f"example{bs}alex"))).all()
        others = (await s.scalars(select(Alias.entity_id).where(Alias.value_norm.like("alex@%")))).all()
        assert alex and not set(alex) & set(others)                               # ambiguous: kept apart
        from masterblaster.core.models import Application
        from masterblaster.machine.queries import list_overview
        app = await s.scalar(select(Application).where(Application.customer_id == customer_id))
        assert app.display_name == "notepad.exe"                                  # processes become applications
        seen = await list_overview(s, "application", [app.id], customer_id)
        assert seen[app.id]["hosts"] == 3                                         # laptop-0042, -0077, -0099
        assert await s.scalar(select(Identity).where(Identity.display_name.ilike("%system%"))) is None
