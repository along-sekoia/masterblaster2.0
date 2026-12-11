"""Phase 5c: posture snapshots, diffs, guardrails, judging, publishing; BloodHound and Graph sources (mocked)."""
import base64
import hashlib
import hmac
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select

from masterblaster.business import services as svc
from masterblaster.connectors.fake.connector import FakeConnector
from masterblaster.core import entities, tenancy
from masterblaster.core.access import context_for, create_user
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer
from masterblaster.machine.models import HostFact, IdentityFact
from masterblaster.publish import engine as pub
from masterblaster.sources import bloodhound as bh
from masterblaster.sources import service as sources
from masterblaster.sources.models import CustomerSource, PostureChange, PostureFact
from masterblaster.sources.posture import apply_snapshot

SYSTEM = Actor.system("test")
T0 = datetime(2026, 9, 1, tzinfo=UTC)


def F(kind, subject, obj="", st=None, ot=None, **attrs):
    return bh.Fact(kind, subject, obj, st, ot, bh._attrs(**attrs))


BASE = {F("member_of", "ADMIN@CORP.EXAMPLE", "DOMAIN ADMINS@CORP.EXAMPLE", "identity", "group", tier0=True),
        F("flag", "DC01.CORP.EXAMPLE", "domain_controller", "host"),
        F("principal", "JDOE@CORP.EXAMPLE", "", "identity", privileged=True, password_set="2026-01-01T00:00:00+00:00",
          sam="jdoe", domain="CORP.EXAMPLE")} | {
    F("controls", f"USER{i}@CORP.EXAMPLE", "FS01.CORP.EXAMPLE", "identity", "host") for i in range(25)}


@pytest.fixture
async def world(engines, box):
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"T-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                             settings={"customers": "a"}, allow_writes=True)
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customer = await s.scalar(select(Customer).where(Customer.tenant_id == tenant.id))
        admin = await create_user(s, SYSTEM, email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                  password=secrets.token_urlsafe(16), soc_role="admin")
        dc = (await entities.upsert(s, SYSTEM, customer.id, "host", "dc01.corp.example")).entity
        fs = (await entities.upsert(s, SYSTEM, customer.id, "host", "fs01.corp.example")).entity
        jdoe = (await entities.upsert(s, SYSTEM, customer.id, "identity", "jdoe@corp.example",
                                      extra_values=["CORP\\jdoe"])).entity
    ctx = await context_for(engines["app"], admin)
    async with scoped_session(engines["app"], all_customers=True) as s:
        src = await sources.add_source(s, box, ctx, customer.id, kind="bloodhound_ce", name="BH",
                                       settings={"url": "http://bh.test", "token_id": "id",
                                                 "token_key": secrets.token_hex(8)})
    return {"customer": customer, "ctx": ctx, "src": src, "dc": dc, "fs": fs, "jdoe": jdoe, "tenant": tenant}


async def snap(engines, w, facts, now):
    async with scoped_session(engines["app"], customer_ids=[w["customer"].id]) as s:
        res = await apply_snapshot(s, w["customer"].id, w["src"].id, facts, now)
        return res, {(c.kind, c.subject, c.object): c for c in res.changes}


async def test_baseline_then_changes(engines, box, world):
    res, _ = await snap(engines, world, BASE, T0)
    assert res.baseline and res.changes == []                                  # first pull: silent
    added = {F("member_of", "JDOE@CORP.EXAMPLE", "DOMAIN ADMINS@CORP.EXAMPLE", "identity", "group", tier0=True),
             F("flag", "SVC@CORP.EXAMPLE", "kerberoastable", "identity"),
             F("admin_to", "JDOE@CORP.EXAMPLE", "FS01.CORP.EXAMPLE", "identity", "host"),
             F("principal", "NEW01.CORP.EXAMPLE", "", "host", created=(T0 + timedelta(hours=1)).isoformat())}
    changed = (BASE - {F("principal", "JDOE@CORP.EXAMPLE", "", "identity", privileged=True,
                         password_set="2026-01-01T00:00:00+00:00", sam="jdoe", domain="CORP.EXAMPLE"),
                       F("member_of", "ADMIN@CORP.EXAMPLE", "DOMAIN ADMINS@CORP.EXAMPLE", "identity", "group",
                         tier0=True)}) | added | {
        F("principal", "JDOE@CORP.EXAMPLE", "", "identity", privileged=True, password_set="2026-09-01T12:00:00+00:00",
          sam="jdoe", domain="CORP.EXAMPLE")}
    res, ch = await snap(engines, world, changed, T0 + timedelta(days=1))
    assert not res.baseline and res.complete
    da = ch[("privileged_membership_added", "JDOE@CORP.EXAMPLE", "DOMAIN ADMINS@CORP.EXAMPLE")]
    assert (da.severity_hint, da.expected) == ("critical", False) and da.subject_entity_id == world["jdoe"].id
    assert "object:tier0" in da.impact and "privileged group" in da.guidance
    assert ch[("kerberoastable_enabled", "SVC@CORP.EXAMPLE", "kerberoastable")].severity_hint == "medium"
    admin = ch[("admin_rights_added", "JDOE@CORP.EXAMPLE", "FS01.CORP.EXAMPLE")]
    assert admin.object_entity_id == world["fs"].id
    assert ("object_created", "NEW01.CORP.EXAMPLE", "") in ch
    assert ch[("password_reset_privileged", "JDOE@CORP.EXAMPLE", "")].after == {
        "password_set": "2026-09-01T12:00:00+00:00"}
    removed = ch[("privileged_membership_removed", "ADMIN@CORP.EXAMPLE", "DOMAIN ADMINS@CORP.EXAMPLE")]
    assert removed.severity_hint == "low"                                       # removals reduce risk

    res, ch = await snap(engines, world, changed, T0 + timedelta(days=2))
    assert res.changes == []                                                    # same state: nothing new


async def test_newly_known_objects_bring_their_relationships_as_baseline(engines, box, world):
    """Relationships are read only for objects MasterBlaster knows; one it learns about later (telemetry saw it)
    brings its existing controllers / admin rights along. Those are its baseline, not posture changes."""
    async def pull(facts, covered, when):
        async with scoped_session(engines["app"], customer_ids=[world["customer"].id]) as s:
            res = await apply_snapshot(s, world["customer"].id, world["src"].id, facts, when, covered=covered)
            return {(c.kind, c.subject, c.object) for c in res.changes}
    await pull(BASE, {"fs01.corp.example"}, T0)
    later = BASE | {F("controls", "HELPDESK@CORP.EXAMPLE", "WS09.CORP.EXAMPLE", "group", "host"),
                    F("admin_to", "NEWUSER@CORP.EXAMPLE", "WS09.CORP.EXAMPLE", "identity", "host"),
                    F("controls", "EVIL@CORP.EXAMPLE", "FS01.CORP.EXAMPLE", "identity", "host")}
    got = await pull(later, {"fs01.corp.example", "ws09.corp.example", "newuser@corp.example"},
                     T0 + timedelta(days=1))
    assert got == {("controller_added", "EVIL@CORP.EXAMPLE", "FS01.CORP.EXAMPLE")}   # only the real change
    again = later | {F("controls", "EVIL@CORP.EXAMPLE", "WS09.CORP.EXAMPLE", "identity", "host")}
    got = await pull(again, {"fs01.corp.example", "ws09.corp.example", "newuser@corp.example"},
                     T0 + timedelta(days=2))
    assert got == {("controller_added", "EVIL@CORP.EXAMPLE", "WS09.CORP.EXAMPLE")}   # covered now: reported


async def test_incomplete_snapshot_holds_removals(engines, box, world):
    await snap(engines, world, BASE, T0)
    partial = {f for f in BASE if f.kind != "controls"} | {
        F("controls", "USER0@CORP.EXAMPLE", "FS01.CORP.EXAMPLE", "identity", "host")}
    res, ch = await snap(engines, world, partial, T0 + timedelta(days=1))
    assert not res.complete and res.held_removals == 24 and not ch           # 25 -> 1 controllers: suspicious
    async with scoped_session(engines["app"], customer_ids=[world["customer"].id]) as s:
        present = (await s.scalars(select(PostureFact).where(PostureFact.kind == "controls",
                                                             PostureFact.present.is_(True)))).all()
        assert len(present) == 25
    res, ch = await snap(engines, world, BASE, T0 + timedelta(days=2))
    assert res.complete and not ch                                              # confirmed: never removed


async def test_grouping_and_judging(engines, box, world):
    await snap(engines, world, BASE, T0)
    many = BASE | {F("admin_to", "JDOE@CORP.EXAMPLE", f"WS{i:02}.CORP.EXAMPLE", "identity", "host")
                   for i in range(15)}
    res, ch = await snap(engines, world, many, T0 + timedelta(days=1))
    grouped = ch[("admin_rights_added", "JDOE@CORP.EXAMPLE", "15 objects")]
    assert grouped.after["count"] == 15 and len(res.changes) == 1

    async with scoped_session(engines["app"], all_customers=True) as s:           # business context
        await svc.set_labels(s, world["ctx"], "host", world["fs"].id, {"criticality": "critical"})
        await svc.create_rule(s, world["ctx"], world["customer"].id, who_kind="identity",
                              who_value="jdoe@corp.example", target_kind="host", target_value="fs01.corp.example",
                              reason="file server admin")
    with_admin = many | {F("admin_to", "JDOE@CORP.EXAMPLE", "FS01.CORP.EXAMPLE", "identity", "host"),
                         F("controls", "EVIL@CORP.EXAMPLE", "FS01.CORP.EXAMPLE", "identity", "host")}
    res, ch = await snap(engines, world, with_admin, T0 + timedelta(days=2))
    ok = ch[("admin_rights_added", "JDOE@CORP.EXAMPLE", "FS01.CORP.EXAMPLE")]
    assert ok.expected and ok.severity_hint == "low" and "file server admin" in ok.expected_reason
    bad = ch[("controller_added", "EVIL@CORP.EXAMPLE", "FS01.CORP.EXAMPLE")]
    assert not bad.expected and bad.severity_hint == "high"                    # object labelled critical


async def test_ordinary_group_membership_changes(engines, box, world):
    from masterblaster.correlate.judge import BusinessView

    def gm(who, group, direct=True):
        return F("group_member", who, group, "identity", "group", direct=direct)
    await snap(engines, world, BASE, T0)                                        # source baselined before groups
    first = BASE | {gm("JDOE@CORP.EXAMPLE", "FINANCE@CORP.EXAMPLE"), gm("ADMIN@CORP.EXAMPLE", "HR@CORP.EXAMPLE")}
    res, ch = await snap(engines, world, first, T0 + timedelta(days=1))
    assert not res.baseline and not ch                                          # new fact kind: its own baseline

    second = (first - {gm("ADMIN@CORP.EXAMPLE", "HR@CORP.EXAMPLE")}) | {
        gm("JDOE@CORP.EXAMPLE", "PROJECT X@CORP.EXAMPLE")}
    res, ch = await snap(engines, world, second, T0 + timedelta(days=2))
    joined = ch[("group_membership_added", "JDOE@CORP.EXAMPLE", "PROJECT X@CORP.EXAMPLE")]
    assert (joined.severity_hint, joined.expected) == ("low", False) and "joined group" in joined.guidance
    assert joined.subject_entity_id == world["jdoe"].id
    assert ch[("group_membership_removed", "ADMIN@CORP.EXAMPLE", "HR@CORP.EXAMPLE")].severity_hint == "info"

    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.set_labels(s, world["ctx"], "identity", world["jdoe"].id, {"identity_type": "executive_vip"})
        await svc.create_rule(s, world["ctx"], world["customer"].id, who_kind="group", who_value="Payroll",
                              target_kind="host", target_value="fs01.corp.example", reason="payroll exports")
    third = second | {gm("JDOE@CORP.EXAMPLE", "PAYROLL@CORP.EXAMPLE", direct=False)}
    res, ch = await snap(engines, world, third, T0 + timedelta(days=3))
    assert ch[("group_membership_added", "JDOE@CORP.EXAMPLE", "PAYROLL@CORP.EXAMPLE")].severity_hint == "medium"

    async with scoped_session(engines["app"], customer_ids=[world["customer"].id]) as s:   # group rules now match
        view = await BusinessView.load(s, world["customer"].id, T0 + timedelta(days=3))
        assert {"finance", "project x", "payroll"} <= view.groups[world["jdoe"].id]
        verdict = view.access(world["jdoe"].id, world["fs"].id)
        assert verdict.expected and "payroll exports" in verdict.reason
        from masterblaster.sources.queries import entity_posture
        groups = (await entity_posture(s, world["jdoe"].id))["groups"]
        assert {g["name"] for g in groups} == {"FINANCE@CORP.EXAMPLE", "PROJECT X@CORP.EXAMPLE", "PAYROLL@CORP.EXAMPLE"}
        assert not next(g for g in groups if g["name"].startswith("PAYROLL"))["direct"]


async def test_directory_names_link_to_telemetry_names(engines, box, world):
    """BloodHound says MSMITH@AD.CORP.EXAMPLE; telemetry only saw the bare username (later): still the same person."""
    p = F("principal", "MSMITH@AD.CORP.EXAMPLE", "", "identity", sam="msmith", domain="AD.CORP.EXAMPLE",
          upn="msmith@ad.corp.example")
    g = F("group_member", "MSMITH@AD.CORP.EXAMPLE", "FINANCE@AD.CORP.EXAMPLE", "identity", "group", direct=True)
    await snap(engines, world, BASE | {p, g}, T0)
    async with scoped_session(engines["app"], all_customers=True) as s:              # telemetry meets her afterwards
        msmith = (await entities.upsert(s, SYSTEM, world["customer"].id, "identity", "msmith")).entity
    await snap(engines, world, BASE | {p, g}, T0 + timedelta(days=1))
    async with scoped_session(engines["app"], customer_ids=[world["customer"].id]) as s:
        rows = (await s.scalars(select(PostureFact).where(PostureFact.subject == "MSMITH@AD.CORP.EXAMPLE"))).all()
        assert {r.kind: r.subject_entity_id for r in rows} == {"principal": msmith.id, "group_member": msmith.id}


async def test_directory_facts_feed_derived_fields(engines, box, world):
    await snap(engines, world, BASE | {F("flag", "JDOE@CORP.EXAMPLE", "tier_zero", "identity")}, T0)
    from masterblaster.machine.aggregate import Resolver
    from masterblaster.machine.derive import recompute_customer
    async with scoped_session(engines["app"], customer_ids=[world["customer"].id]) as s:
        r = Resolver(s, world["customer"].id, SYSTEM)
        await r.host(None, "dc01.corp.example")
        await r.identity("jdoe@corp.example")
        await recompute_customer(s, world["customer"].id)
        assert (await s.get(HostFact, world["dc"].id)).derived_role == "domain_controller"   # no telemetry needed
        assert (await s.get(IdentityFact, world["jdoe"].id)).privileged


async def test_posture_changes_publish_once(engines, box, world):
    await snap(engines, world, BASE, T0)
    await snap(engines, world, BASE | {F("entra_role", "JDOE@CORP.EXAMPLE", "Global Administrator", "identity",
                                         "other", tier0=True)}, datetime.now(UTC))
    async with scoped_session(engines["app"], all_customers=True) as s:
        sc = await s.get(Customer, world["customer"].id)
        sc.enabled = True
        t = await s.get(type(world["tenant"]), world["tenant"].id)
        t.send_enabled = True
    async with scoped_session(engines["app"], all_customers=True) as s:
        from masterblaster.publish import service as publish
        await publish.provision(s, box, world["ctx"], world["customer"].id)
    fake = FakeConnector({"customers": "a"}, allow_writes=True)
    now = datetime.now(UTC)
    await pub.run_once(engines["app"], box, now=now, connector_factory=lambda t: fake)
    events = [e["masterblaster"]["context"] for e in fake.delivered["a"]]
    pc = [e for e in events if e["type"] == "posture_change"]
    assert len(pc) == 1 and pc[0]["change"]["kind"] == "entra_role_added"
    assert pc[0]["severity_hint"] == "critical" and pc[0]["expected"] is False
    assert pc[0]["change"]["source"] == "bloodhound_ce" and "jdoe@corp.example" in pc[0]["match_keys"]
    raw = next(e for e in fake.delivered["a"] if e["masterblaster"]["context"]["type"] == "posture_change")
    assert raw["event"]["action"] == "posture_change_detected"
    await pub.run_once(engines["app"], box, now=now + timedelta(days=8), connector_factory=lambda t: fake)
    again = [e["masterblaster"]["context"] for e in fake.delivered["a"][len(events):]]
    assert again and not [e for e in again if e["type"] == "posture_change"]    # weekly snapshot: not re-sent
    await pub.run_once(engines["app"], box, now=now + timedelta(days=40), connector_factory=lambda t: fake)
    late = [e["masterblaster"]["context"] for e in fake.delivered["a"]]
    assert not [e for e in late if e["type"] == "posture_change" and e["state"] == "revoked"]   # never revoked


async def test_membership_alert_setting(engines, box, world):
    """Alert on all group membership changes, or only administrative ones (held-back changes stay visible here)."""
    def gm(who, group):
        return F("group_member", who, group, "identity", "group", direct=True)
    with pytest.raises(ValueError):
        async with scoped_session(engines["app"], all_customers=True) as s:
            await sources.set_membership_alerts(s, world["ctx"], world["src"].id, "some")
    async with scoped_session(engines["app"], all_customers=True) as s:
        row = await sources.set_membership_alerts(s, world["ctx"], world["src"].id, "privileged")
        assert sources.membership_alerts(row) == "privileged"
    state = BASE | {gm("JDOE@CORP.EXAMPLE", "FINANCE@CORP.EXAMPLE")}
    await snap(engines, world, BASE, T0)
    await snap(engines, world, state, T0 + timedelta(hours=1))                  # group facts: silent baseline

    async def pull(facts, when, setting):
        async with scoped_session(engines["app"], customer_ids=[world["customer"].id]) as s:
            res = await apply_snapshot(s, world["customer"].id, world["src"].id, facts, when, membership_alerts=setting)
            return {(c.kind, c.object): c.publish for c in res.changes}
    now = datetime.now(UTC)
    state |= {gm("JDOE@CORP.EXAMPLE", "HR@CORP.EXAMPLE"),
              F("member_of", "JDOE@CORP.EXAMPLE", "DOMAIN ADMINS@CORP.EXAMPLE", "identity", "group", tier0=True)}
    assert await pull(state, now - timedelta(hours=2), "privileged") == {
        ("group_membership_added", "HR@CORP.EXAMPLE"): False,                     # recorded, not sent
        ("privileged_membership_added", "DOMAIN ADMINS@CORP.EXAMPLE"): True}

    async with scoped_session(engines["app"], all_customers=True) as s:
        (await s.get(Customer, world["customer"].id)).enabled = True
        (await s.get(type(world["tenant"]), world["tenant"].id)).send_enabled = True
    async with scoped_session(engines["app"], all_customers=True) as s:
        from masterblaster.publish import service as publish
        await publish.provision(s, box, world["ctx"], world["customer"].id)
    fake = FakeConnector({"customers": "a"}, allow_writes=True)

    def sent(start=0):
        return [(e["change"]["kind"], e["change"]["object"]) for e in
                (x["masterblaster"]["context"] for x in fake.delivered["a"][start:]) if e["type"] == "posture_change"]
    await pub.run_once(engines["app"], box, now=now, connector_factory=lambda t: fake)
    assert sent() == [("privileged_membership_added", "DOMAIN ADMINS@CORP.EXAMPLE")]

    async with scoped_session(engines["app"], all_customers=True) as s:              # switch to all changes
        await sources.set_membership_alerts(s, world["ctx"], world["src"].id, "all")
    state |= {gm("JDOE@CORP.EXAMPLE", "PAYROLL@CORP.EXAMPLE")}
    assert await pull(state, now - timedelta(hours=1), "all") == {
        ("group_membership_added", "PAYROLL@CORP.EXAMPLE"): True}
    before = len(fake.delivered["a"])
    await pub.run_once(engines["app"], box, now=now + timedelta(minutes=5), connector_factory=lambda t: fake)
    assert sent(before) == [("group_membership_added", "PAYROLL@CORP.EXAMPLE")]   # HR (held earlier) stays unsent

    async with scoped_session(engines["app"], customer_ids=[world["customer"].id]) as s:
        from masterblaster.sources.queries import entity_posture
        shown = {c["object"]: c["publish"] for c in (await entity_posture(s, world["jdoe"].id))["changes"]}
        assert shown["HR@CORP.EXAMPLE"] is False and shown["PAYROLL@CORP.EXAMPLE"] is True


# --- sources (mocked) -------------------------------------------------------------------------------------------------


def test_bloodhound_signature_matches_reference_algorithm():
    c = bh.BloodHoundClient("http://bh.test", "token-id", "token-key")
    headers = c.signed_headers("GET", "/api/v2/available-domains", None)
    d = hmac.new(b"token-key", None, hashlib.sha256)
    d.update(b"GET/api/v2/available-domains")
    d = hmac.new(d.digest(), None, hashlib.sha256)
    d.update(headers["RequestDate"][:13].encode())
    d = hmac.new(d.digest(), None, hashlib.sha256)
    assert headers["Signature"] == base64.b64encode(d.digest()).decode()
    assert headers["Authorization"] == "bhesignature token-id"
    assert bh.epoch_to_iso(0) is None and bh.epoch_to_iso(1685544294).startswith("2023-05-31T14:44:54")


def mock_bloodhound(calls: list):
    nodes = {
        "Computer": {"1": {"objectId": "S-1-5-21-9-1001", "isTierZero": True, "label": "DC01.CORP.EXAMPLE",
                           "properties": {"name": "DC01.CORP.EXAMPLE", "isdc": True, "whencreated": 1600000000}},
                     "2": {"objectId": "S-1-5-21-9-1002", "lastSeen": "2020-01-01T00:00:00Z",
                           "properties": {"name": "OLD.CORP.EXAMPLE"}}},
        "User": {"3": {"objectId": "S-1-5-21-9-1103", "properties": {
            "name": "SVC@CORP.EXAMPLE", "samaccountname": "svc", "domain": "CORP.EXAMPLE", "hasspn": True,
            "enabled": True, "pwdlastset": 1700000000}}},
        "Group": {"4": {"objectId": "S-1-5-21-9-512", "properties": {"name": "DOMAIN ADMINS@CORP.EXAMPLE"}}},
        "AZUser": {},
    }

    def handle(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        assert req.headers["Authorization"].startswith("bhesignature ")
        if req.url.path == "/api/version":
            return httpx.Response(200, json={"data": {"server_version": "v9.9.1"}})
        if req.url.path.endswith("/cypher"):
            q = json.loads(req.content)["query"]
            for marker, graph in ENTRA_GRAPHS.items():
                if marker in q:
                    return httpx.Response(200, json={"data": graph})
            if "AZHasRole" in q:
                return httpx.Response(200, json={"data": {
                    "nodes": {"7": {"properties": {"userprincipalname": "ceo@corp.example"}},
                              "8": {"isTierZero": True, "properties": {"displayname": "Global Administrator"}}},
                    "edges": [{"source": "7", "target": "8", "kind": "AZHasRole"}]}})
            if "MemberOf" in q:
                return httpx.Response(200, json={"data": MEMBERSHIP_GRAPH})
            label = q.split(":")[1].split(")")[0]
            return httpx.Response(200, json={"data": {"nodes": nodes[label], "edges": []}})
        if "/controllers" in req.url.path:
            return httpx.Response(200, json={"count": 1, "data": [{"name": "HELPDESK@CORP.EXAMPLE", "label": "Group"}]})
        if "/members" in req.url.path:
            return httpx.Response(200, json={"count": 1, "data": [{"name": "ADMIN@CORP.EXAMPLE", "label": "User"}]})
        if "/admin-rights" in req.url.path:
            return httpx.Response(200, json={"count": 1, "data": [{"name": "FS01.CORP.EXAMPLE", "label": "Computer"}]})
        return httpx.Response(404)
    return httpx.MockTransport(handle)


def _g(rid, name):
    return {"kinds": ["Group", "Base"], "objectId": f"S-1-5-21-9-{rid}", "properties": {"name": name}}


def _n(kind, oid, name, **extra):
    return {"kinds": [kind, "Base"], "objectId": oid, "properties": {"name": name}, **extra}


MEMBERSHIP_GRAPH = {
    "nodes": {"u1": _n("User", "S-1-5-21-9-1103", "SVC@CORP.EXAMPLE"),
              "u2": _n("User", "S-1-5-21-9-1104", "GONE@CORP.EXAMPLE", lastSeen="2020-01-01T00:00:00Z"),
              "c1": _n("Computer", "S-1-5-21-9-1001", "WS1.CORP.EXAMPLE"),
              "g1": _g(1201, "FINANCE@CORP.EXAMPLE"), "g2": _g(1202, "ALL STAFF@CORP.EXAMPLE"),
              "g3": _g(513, "DOMAIN USERS@CORP.EXAMPLE"), "g4": _g(512, "DOMAIN ADMINS@CORP.EXAMPLE"),
              "g5": _n("Group", "CORP.EXAMPLE-S-1-5-11", "AUTHENTICATED USERS@CORP.EXAMPLE"),
              "g6": _g(1203, "WORKSTATIONS@CORP.EXAMPLE"), "g7": _g(1204, "DENIED RODC@CORP.EXAMPLE"),
              "g8": _g(1205, "PRE-WINDOWS 2000@CORP.EXAMPLE")},
    "edges": [{"source": a, "target": b, "kind": "MemberOf"} for a, b in (
        ("u1", "g1"), ("g1", "g2"), ("g2", "g1"),                                    # nesting, with a loop
        ("u1", "g3"), ("u1", "g4"), ("u1", "g5"), ("u2", "g1"), ("c1", "g6"),
        ("g4", "g7"), ("g3", "g8"))]}                                    # only through Domain Admins / Users


def _az(kind, name, tier0=False, **props):
    return {"kind": kind, "isTierZero": tier0, "properties": {"name": name, **props}}


def _edges(kind, *pairs):
    return [{"source": a, "target": b, "kind": kind} for a, b in pairs]


ENTRA_GRAPHS = {   # query marker -> graph (checked before the AD queries)
    "AZMemberOf": {"nodes": {
        "u": _az("AZUser", "ANNA@CORP.EXAMPLE", userprincipalname="anna@corp.example"),
        "d": _az("AZDevice", "LAPTOP-7", displayname="laptop-7"),
        "g1": _az("AZGroup", "SALES", displayname="Sales"), "g2": _az("AZGroup", "ALL", displayname="All staff"),
        "g3": _az("AZGroup", "PIM ADMINS", tier0=True, displayname="PIM admins")},
        "edges": _edges("AZMemberOf", ("u", "g1"), ("g1", "g2"), ("u", "g3"), ("d", "g1"))},
    "AZOwns": {"nodes": {"u": _az("AZUser", "ANNA", userprincipalname="anna@corp.example"),
                         "a": _az("AZApp", "PAYROLL APP", displayname="Payroll app")},
               "edges": _edges("AZOwns", ("u", "a"))},
    "AZServicePrincipal": {"nodes": {"s": _az("AZServicePrincipal", "SYNC", displayname="Sync service"),
                                     "r": _az("AZRole", "GA", tier0=True, displayname="Global Administrator")},
                           "edges": _edges("AZHasRole", ("s", "r"))},
    "AZOwner": {"nodes": {"u": _az("AZUser", "ANNA", userprincipalname="anna@corp.example"),
                          "m": _az("AZManagementGroup", "ROOT MG", displayname="Tenant Root Group"),
                          "r": _az("AZResourceGroup", "RG-WEB", displayname="rg-web")},
                "edges": _edges("AZOwner", ("u", "m")) + _edges("AZUserAccessAdministrator", ("u", "r"))},
}


def test_bloodhound_pull_reads_entra():
    c = bh.BloodHoundClient("http://bh.test", "id", "key", transport=mock_bloodhound([]))
    res = bh.pull(c, known_host=lambda n: False, known_identity=lambda n, sam: False,
                  now=datetime(2026, 9, 1, tzinfo=UTC))
    got = {(f.kind, f.subject, f.object): f.attr_dict for f in res.facts if f.kind in bh.ENTRA_KINDS}
    assert got[("entra_group_member", "anna@corp.example", "Sales")]["direct"] is True
    assert got[("entra_group_member", "anna@corp.example", "All staff")]["direct"] is False      # nested
    assert got[("entra_group_member", "anna@corp.example", "PIM admins")]["tier0"] is True
    assert ("entra_group_member", "laptop-7", "Sales") in got                                    # devices too
    assert got[("owns", "anna@corp.example", "Payroll app")]["target_kind"] == "app"
    assert got[("app_role", "Sync service", "Global Administrator")]["tier0"] is True
    assert got[("azure_control", "anna@corp.example", "Tenant Root Group")] == {
        "target_kind": "managementgroup", "right": "Owner", "tier0": True}
    assert got[("azure_control", "anna@corp.example", "rg-web")]["right"] == "UserAccessAdministrator"
    assert res.stats["entra_facts"] == len(got)


def test_bloodhound_pull_resolves_ordinary_group_membership():
    c = bh.BloodHoundClient("http://bh.test", "id", "key", transport=mock_bloodhound([]))
    res = bh.pull(c, known_host=lambda n: False, known_identity=lambda n, sam: False,
                  now=datetime(2026, 9, 1, tzinfo=UTC))
    got = {(f.subject, f.object, f.subject_type, f.attr_dict["direct"]) for f in res.facts if f.kind == "group_member"}
    assert got == {("SVC@CORP.EXAMPLE", "FINANCE@CORP.EXAMPLE", "identity", True),
                   ("SVC@CORP.EXAMPLE", "ALL STAFF@CORP.EXAMPLE", "identity", False),          # nested
                   ("WS1.CORP.EXAMPLE", "WORKSTATIONS@CORP.EXAMPLE", "host", True)}
    # privileged groups stay member_of (BloodHound-resolved); groups reached only through a privileged or a
    # catch-all group are not repeated; catch-all groups and stale accounts are left out
    assert res.stats["group_memberships"] == 3


def test_bloodhound_pull_shapes_and_bounds():
    calls = []
    c = bh.BloodHoundClient("http://bh.test", "id", "key", transport=mock_bloodhound(calls))
    res = bh.pull(c, known_host=lambda n: False, known_identity=lambda n, sam: sam == "CORP\\svc",
                  now=datetime(2026, 9, 1, tzinfo=UTC))
    kinds = {(f.kind, f.subject, f.object) for f in res.facts}
    assert ("flag", "DC01.CORP.EXAMPLE", "domain_controller") in kinds
    assert ("controls", "HELPDESK@CORP.EXAMPLE", "DC01.CORP.EXAMPLE") in kinds              # Tier Zero object
    assert ("member_of", "ADMIN@CORP.EXAMPLE", "DOMAIN ADMINS@CORP.EXAMPLE") in kinds       # privileged group (RID)
    assert ("admin_to", "SVC@CORP.EXAMPLE", "FS01.CORP.EXAMPLE") in kinds                  # known identity only
    assert ("flag", "SVC@CORP.EXAMPLE", "kerberoastable") in kinds
    assert ("entra_role", "ceo@corp.example", "Global Administrator") in kinds
    assert not any("OLD.CORP.EXAMPLE" in (f.subject, f.object) for f in res.facts)         # stale: ignored
    assert res.stats["computers_stale_skipped"] == 1
    assert {m for m, p in calls if not p.endswith("/cypher")} == {"GET"}                   # reads only


async def test_source_run_records_errors(engines, box, world):
    class Broken:
        def version(self):
            raise bh.BloodHoundError("unreachable")
    res = await sources.run_source(engines["app"], box, world["src"].id, client=Broken())
    assert "unreachable" in res.error
    async with scoped_session(engines["app"], all_customers=True) as s:
        row = await s.get(CustomerSource, world["src"].id)
        assert row.last_error and row.last_run
    async with scoped_session(engines["app"], customer_ids=[]) as s:                         # partners: other customers
        assert (await s.scalars(select(PostureChange))).all() == []


async def test_ui_and_api_render_posture(engines, box, world):
    import re as _re

    from masterblaster.api.main import create_app
    from masterblaster.core.tokens import create_token
    await snap(engines, world, BASE, T0)
    await snap(engines, world, BASE | {F("admin_to", "JDOE@CORP.EXAMPLE", "DC01.CORP.EXAMPLE", "identity", "host")},
               datetime.now(UTC))
    async with scoped_session(engines["app"], all_customers=True) as s:
        token = (await create_token(s, world["ctx"], "t"))[1]
    app = create_app(engine=engines["app"], box=box, secret_key=secrets.token_urlsafe(32), cookie_secure=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test",
                                 headers={"Authorization": f"Bearer {token}"}) as c:
        sid = world["customer"].id
        gl = (await c.get(f"/api/v1/customers/{sid}/groups")).json()
        assert gl[0] == {"name": "DOMAIN ADMINS@CORP.EXAMPLE", "privileged": True, "members": 1, "known": 0,
                         "directory": "Active Directory"}
        mem = (await c.get(f"/api/v1/customers/{sid}/groups/members", params={"group": gl[0]["name"]})).json()
        assert [m["name"] for m in mem] == ["ADMIN@CORP.EXAMPLE"]
        changes = (await c.get(f"/api/v1/customers/{sid}/posture-changes")).json()
        assert [x["kind"] for x in changes] == ["admin_rights_added"]
        p = (await c.get(f"/api/v1/entities/identity/{world['jdoe'].id}/posture")).json()
        assert p["known"] and p["changes"] and any(h["what"] == "DC01.CORP.EXAMPLE" for h in p["has"])
        srcs = (await c.get(f"/api/v1/admin/customers/{sid}/sources")).json()
        assert srcs[0]["kind"] == "bloodhound_ce" and srcs[0]["has_secrets"] and "token_key" not in srcs[0]["settings"]
        r = await c.patch(f"/api/v1/admin/sources/{srcs[0]['id']}", json={"membership_alerts": "privileged"})
        assert r.status_code == 200 and r.json()["settings"]["membership_alerts"] == "privileged"
        assert r.json()["enabled"]                                                  # untouched
        assert (await c.patch(f"/api/v1/admin/sources/{srcs[0]['id']}",
                              json={"membership_alerts": "some"})).status_code == 422
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mb.test") as c:
        from masterblaster.core.access import hash_password
        from masterblaster.core.models import AppUser
        pw = secrets.token_urlsafe(16)
        async with scoped_session(engines["app"], all_customers=True) as s:
            (await s.get(AppUser, world["ctx"].user_id)).password_hash = hash_password(pw)
        page = await c.get("/login")
        csrf = _re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        await c.post("/login", data={"email": world["ctx"].email, "password": pw, "next": "/", "csrf": csrf})
        tab = await c.get(f"/customers/{world['customer'].id}", params={"tab": "posture"})
        assert tab.status_code == 200 and "is now local administrator on DC01.CORP.EXAMPLE" in tab.text
        gtab = (await c.get(f"/customers/{world['customer'].id}", params={"tab": "groups"})).text
        assert "DOMAIN ADMINS@CORP.EXAMPLE" in gtab and "privileged" in gtab
        gm = (await c.get(f"/customers/{world['customer'].id}",
                          params={"tab": "groups", "group": "DOMAIN ADMINS@CORP.EXAMPLE"})).text
        assert "ADMIN@CORP.EXAMPLE" in gm and "not seen in telemetry" in gm
        listing = (await c.get(f"/customers/{world['customer'].id}", params={"tab": "identity"})).text
        assert "<th>Groups</th><th>Needs attention</th>" in listing and "jdoe@corp.example" in listing
        assert "directory change nobody explained" in listing        # jdoe: the unexplained admin-rights change
        hosts = (await c.get(f"/customers/{world['customer'].id}", params={"tab": "host"})).text
        assert "<th>Accounts</th><th>Needs attention</th>" in hosts
        ent = await c.get(f"/entities/identity/{world['jdoe'].id}")
        assert 'id="has-title"' in ent.text and "DC01.CORP.EXAMPLE" in ent.text           # directory reach
        pub_page = await c.get(f"/admin/publish/{world['customer'].id}")
        assert "Direct sources" in pub_page.text and "BH" in pub_page.text and "Pull now" in pub_page.text
        assert "Alert on group membership changes" in pub_page.text
        assert _re.search(r'<option value="privileged" selected>', pub_page.text)            # set through the API
        csrf = _re.search(r'name="csrf" value="([^"]+)"', pub_page.text).group(1)
        r = await c.post(f"/admin/sources/{world['src'].id}/membership-alerts",
                         data={"csrf": csrf, "membership_alerts": "all"})
        assert r.status_code == 303
        assert _re.search(r'<option value="all" selected>',
                          (await c.get(f"/admin/publish/{world['customer'].id}")).text)


