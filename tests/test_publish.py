"""Phase 4 publishing: event shape, reconcile/outbox/deliver/verify, gates, retries; live Elastic round trip."""
import json
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select

from masterblaster.business import services as svc
from masterblaster.connectors.fake.connector import FakeConnector
from masterblaster.core import entities, tenancy
from masterblaster.core.access import context_for, create_user
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer, Tenant
from masterblaster.publish import engine as eng
from masterblaster.publish import service as publish
from masterblaster.publish.models import Outbox, PublishedRecord, SnapshotRun
from masterblaster.publish.records import flat_keys
from masterblaster.schema.fields import load

SYSTEM = Actor.system("test")
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def allowed_keys() -> set[str]:
    fs = load()
    return {f.name for f in fs.fields} | {e.name for e in fs.ecs}


async def _world(engines, box, *, siem_type="fake", settings=None, customers=("a", "b")):
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"T-{uuid.uuid4().hex[:6]}", siem_type=siem_type,
                                             settings=settings or {"customers": ",".join(customers), "region": "eu"},
                                             allow_writes=True)
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        partner = await tenancy.create_partner(s, SYSTEM, f"MSP-{uuid.uuid4().hex[:6]}")
        sc = {x.external_id: x
              for x in (await s.scalars(select(Customer).where(Customer.tenant_id == tenant.id))).all()}
        for x in sc.values():
            await tenancy.assign_customer(s, SYSTEM, x, partner)
        admin = await create_user(s, SYSTEM, email=f"admin-{uuid.uuid4().hex[:6]}@example.com",
                                  password=secrets.token_urlsafe(16), soc_role="admin")
        first = sc[customers[0]]
        await tenancy.set_customer_enabled(s, SYSTEM, first, True)
        dc = (await entities.upsert(s, SYSTEM, first.id, "host", "dc01.alpha.example",
                                    extra_values=["10.0.0.5"])).entity
        jdoe = (await entities.upsert(s, SYSTEM, first.id, "identity", "jdoe@alpha.example")).entity
        await entities.upsert(s, SYSTEM, first.id, "host", "unlabelled.alpha.example")   # never published
    ctx = await context_for(engines["app"], admin)
    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.set_labels(s, ctx, "host", dc.id, {"criticality": "tier0", "asset_role": "domain_controller"})
        await svc.set_labels(s, ctx, "identity", jdoe.id, {"identity_type": "it_admin"})
        rule = await svc.create_rule(s, ctx, first.id, who_kind="identity", who_value="jdoe@alpha.example",
                                     target_kind="host", target_value="dc01.alpha.example", how=["remote_interactive"],
                                     reason="domain admin")
        trip = await svc.create_context(s, ctx, first.id, kind="travel", title="Lima trip",
                                        valid_until=datetime.now(UTC) + timedelta(hours=1),
                                        entities=[{"type": "identity", "value": "jdoe@alpha.example"}],
                                        countries=["PE"])
        await entities.add_known_address(s, SYSTEM, first.id, "198.51.100.7/32", "scanner", label="pentest box")
        t = await s.get(Tenant, tenant.id)
        t.send_enabled = True
    async with scoped_session(engines["app"], all_customers=True) as s:
        await publish.provision(s, box, ctx, first.id)
    return {"tenant": tenant, "ctx": ctx, "customer": first, "other": sc[customers[1]], "dc": dc, "jdoe": jdoe,
            "rule": rule, "trip": trip}


async def _rows(engines, customer_id, **where):
    async with scoped_session(engines["app"], all_customers=True) as s:
        q = select(Outbox).where(Outbox.customer_id == customer_id).order_by(Outbox.id)
        for k, val in where.items():
            q = q.where(getattr(Outbox, k) == val)
        return (await s.scalars(q)).all()


@pytest.fixture
async def world(engines, box):
    w = await _world(engines, box)
    fake = FakeConnector({"customers": "a,b"}, allow_writes=True)
    w["fake"] = fake
    w["factory"] = lambda tenant: fake
    return w


async def test_first_tick_sends_a_verified_snapshot(engines, box, world):
    res = await eng.run_once(engines["app"], box, now=NOW, connector_factory=world["factory"])
    assert not res.errors, res.errors
    rec = res.reconciled[world["customer"].name]
    # host, identity, rule, travel, address, digest, marker
    assert rec.snapshot_id and rec.queued == res.delivered == 7
    assert world["other"].name not in res.reconciled                 # disabled customer: nothing
    sent = world["fake"].delivered["a"]
    assert len(sent) == 7 and "b" not in world["fake"].delivered
    detection = ("host.", "user.", "process.", "file.", "source.", "destination.", "url.", "dns.")
    for ev in sent:
        extra = flat_keys(ev) - allowed_keys()
        assert not extra, f"undeclared fields {extra}"
        triggers = [k for k in flat_keys(ev) if k.startswith(detection)]   # SIEM rules match these
        assert not triggers, f"context event carries detection fields {triggers}"
        assert ev["masterblaster"]["context"]["snapshot_id"] == rec.snapshot_id
    ctx = {e["masterblaster"]["context"]["type"]: e["masterblaster"]["context"] for e in sent}
    assert ctx["host"]["criticality"] == "tier0" and "10.0.0.5" in ctx["host"]["match_keys"]
    assert "dc01" in ctx["host"]["match_keys"] and "tier0" in ctx["host"]["guidance"]
    assert ctx["identity"]["criticality"] == "high"                  # it_admin floor
    assert ctx["access_rule"]["expected"] is True and "domain admin" in ctx["access_rule"]["guidance"]
    assert ctx["context"]["state"] == "active" and "PE" in ctx["context"]["guidance"]
    assert ctx["digest"]["digest"]["it_users"] == ["jdoe@alpha.example"]
    assert ctx["snapshot_marker"]["snapshot_total"] == 7
    assert sent[-1]["masterblaster"]["context"]["type"] == "snapshot_marker"
    seqs = [e["masterblaster"]["context"]["snapshot_seq"] for e in sent]
    assert seqs == list(range(1, 8))

    later = await eng.run_once(engines["app"], box, now=NOW + timedelta(minutes=3),
                               connector_factory=world["factory"])
    assert later.verified == [f"{rec.snapshot_id}: ok"] and later.delivered == 0
    async with scoped_session(engines["app"], all_customers=True) as s:
        run = await s.get(SnapshotRun, rec.snapshot_id)
        assert run.verify_status == "ok" and run.verified_count == 7


async def test_deltas_revokes_and_expiry(engines, box, world):
    f = world["factory"]
    await eng.run_once(engines["app"], box, now=NOW, connector_factory=f)
    quiet = await eng.run_once(engines["app"], box, now=NOW + timedelta(minutes=1), connector_factory=f)
    assert quiet.reconciled[world["customer"].name].queued == 0          # nothing changed: nothing sent

    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.set_labels(s, world["ctx"], "host", world["dc"].id, {"notes": "primary DC"})
        await svc.delete_rule(s, world["ctx"], world["rule"].id)
    res = await eng.run_once(engines["app"], box, now=NOW + timedelta(minutes=2), connector_factory=f)
    r = res.reconciled[world["customer"].name]
    assert (r.queued, r.revoked) == (1, 1)                            # host delta (+ digest unchanged), rule revoked
    new = [e["masterblaster"]["context"] for e in world["fake"].delivered["a"][7:]]
    revoke = next(c for c in new if c["state"] == "revoked")
    assert revoke["type"] == "access_rule" and revoke["is_active"] is False and revoke["match_keys"]
    host = next(c for c in new if c["type"] == "host")
    assert host["notes"] == "primary DC" and host["sync_type"] == "delta" and "snapshot_id" not in host
    old_versions = [e["masterblaster"]["context"]["version"] for e in world["fake"].delivered["a"][:7]]
    assert host["version"] > max(old_versions)

    # the trip ends in real time (valid_until = creation + 1h): the state flips to expired without any edit
    res = await eng.run_once(engines["app"], box, now=datetime.now(UTC) + timedelta(hours=2),
                             connector_factory=f)
    states = {e["masterblaster"]["context"]["record_id"]: e["masterblaster"]["context"]["state"]
              for e in world["fake"].delivered["a"]}
    assert states[f"context:{world['trip'].id}"] == "expired"


async def test_weekly_snapshot_reannounces_tombstones(engines, box, world):
    f = world["factory"]
    await eng.run_once(engines["app"], box, now=NOW, connector_factory=f)
    async with scoped_session(engines["app"], all_customers=True) as s:
        await svc.delete_rule(s, world["ctx"], world["rule"].id)
    await eng.run_once(engines["app"], box, now=NOW + timedelta(minutes=1), connector_factory=f)
    res = await eng.run_once(engines["app"], box, now=NOW + timedelta(days=7, minutes=1), connector_factory=f)
    snap = res.reconciled[world["customer"].name]
    assert snap.snapshot_id and snap.revoked == 1
    in_snap = [e["masterblaster"]["context"] for e in world["fake"].delivered["a"]
               if e["masterblaster"]["context"].get("snapshot_id") == snap.snapshot_id]
    assert [c["state"] for c in in_snap if c["type"] == "access_rule"] == ["revoked"]
    assert in_snap[-1]["snapshot_total"] == len(in_snap)


class Flaky(FakeConnector):
    def __init__(self, failures: int):
        super().__init__({"customers": "a,b"}, allow_writes=True)
        self.failures = failures

    def publish(self, customer, destination, events):
        if self.failures:
            self.failures -= 1
            raise RuntimeError("SIEM unavailable")
        return super().publish(customer, destination, events)


async def test_failures_back_off_and_keep_order(engines, box, world):
    flaky = Flaky(failures=2)
    res = await eng.run_once(engines["app"], box, now=NOW, connector_factory=lambda t: flaky)
    assert res.failed_batches == 1 and res.delivered == 0
    pending = await _rows(engines, world["customer"].id, status="pending")
    assert len(pending) == 7 and pending[0].attempts == 1 and "SIEM unavailable" in pending[0].last_error
    assert pending[0].next_attempt_at == NOW + timedelta(seconds=30)
    early = await eng.run_once(engines["app"], box, now=NOW + timedelta(seconds=10), connector_factory=lambda t: flaky)
    assert early.failed_batches == 0 and early.delivered == 0       # still backing off: not even tried
    await eng.run_once(engines["app"], box, now=NOW + timedelta(seconds=31), connector_factory=lambda t: flaky)
    assert (await _rows(engines, world["customer"].id, status="pending"))[0].next_attempt_at == \
        NOW + timedelta(seconds=31 + 60)
    ok = await eng.run_once(engines["app"], box, now=NOW + timedelta(seconds=200), connector_factory=lambda t: flaky)
    assert ok.delivered == 7 and not await _rows(engines, world["customer"].id, status="pending")
    sent = [e["masterblaster"]["context"]["snapshot_seq"] for e in flaky.delivered["a"]]
    assert sent == list(range(1, 8))


async def test_send_switch_and_gates(engines, box, world):
    async with scoped_session(engines["app"], all_customers=True) as s:
        await publish.set_tenant_switches(s, world["ctx"], world["tenant"].id, send_enabled=False)
    res = await eng.run_once(engines["app"], box, now=NOW, connector_factory=world["factory"])
    assert res.reconciled == {} and not world["fake"].delivered
    async with scoped_session(engines["app"], all_customers=True) as s:
        st = await publish.status(s, world["customer"].id)
        assert st["blockers"] == ["sending is off for this tenant"]
        with pytest.raises(ValueError):
            await publish.request_snapshot(s, world["ctx"], world["customer"].id)
        await publish.set_tenant_switches(s, world["ctx"], world["tenant"].id, send_enabled=True, allow_writes=False)
        with pytest.raises(RuntimeError):                       # ProvisioningDisabled: the connector refuses
            await publish.provision(s, box, world["ctx"], world["other"].id)
        st = await publish.status(s, world["other"].id)
        assert "no destination provisioned" in st["blockers"] and "platform writes are off for this tenant" \
            in st["blockers"]
    async with scoped_session(engines["app"], all_customers=True) as s:
        assert await s.scalar(select(func.count()).select_from(Outbox)) == 0
        assert await s.scalar(select(func.count()).select_from(PublishedRecord)) == 0


async def test_preview_and_manual_snapshot(engines, box, world):
    async with scoped_session(engines["app"], all_customers=True) as s:
        events = await publish.preview(s, world["ctx"], world["customer"].id)
        assert len(events) == 6 and {e["event"]["action"] for e in events} == {"preview"}
        assert await s.scalar(select(func.count()).select_from(Outbox)) == 0
        sid = await publish.request_snapshot(s, world["ctx"], world["customer"].id)
    assert len(await _rows(engines, world["customer"].id, snapshot_id=sid)) == 7


async def test_partner_cannot_see_other_partners_outbox(engines, box, world):
    await eng.run_once(engines["app"], box, now=NOW, connector_factory=world["factory"])
    async with scoped_session(engines["app"], customer_ids=[world["other"].id]) as s:
        assert await s.scalar(select(func.count()).select_from(Outbox)) == 0
        assert await s.scalar(select(func.count()).select_from(PublishedRecord)) == 0
    async with scoped_session(engines["app"], customer_ids=[world["customer"].id]) as s:
        assert await s.scalar(select(func.count()).select_from(Outbox)) == 7


# --- live: curate -> event -> indexed -> verified, on the local Elastic stack ---------------------------------------


@pytest.mark.elastic
async def test_live_elastic_round_trip(engines, box, monkeypatch):
    url, password = os.environ.get("MB_TEST_ELASTIC_URL"), os.environ.get("MB_TEST_ELASTIC_PASSWORD")
    if not url or not password:
        pytest.skip("MB_TEST_ELASTIC_URL / MB_TEST_ELASTIC_PASSWORD not set (live Elastic tests skipped)")
    run = uuid.uuid4().hex[:8]
    a, b = f"pub_{run}_a", f"pub_{run}_b"
    try:
        w = await _world(engines, box, siem_type="elastic", customers=(a, b),
                         settings={"url": url, "username": "elastic", "password": password, "customers": f"{a},{b}"})
        res = await eng.run_once(engines["app"], box, now=datetime.now(UTC))
        assert not res.errors, res.errors
        snap = res.reconciled[w["customer"].name].snapshot_id
        assert res.delivered == 7
        monkeypatch.setattr(eng, "VERIFY_AFTER", timedelta(0))
        verified = await eng.run_once(engines["app"], box, now=datetime.now(UTC))
        assert verified.verified == [f"{snap}: ok"], verified
        admin = httpx.Client(auth=("elastic", password), timeout=30)
        hits = admin.post(f"{url}/logs-masterblaster.context-{a}/_search", json={
            "query": {"term": {"masterblaster.context.match_keys": "dc01"}}}).json()["hits"]["hits"]
        assert hits and hits[0]["_source"]["masterblaster"]["context"]["criticality"] == "tier0"
    finally:
        admin = httpx.Client(auth=("elastic", password), timeout=30)
        admin.delete(f"{url}/_data_stream/logs-masterblaster.context-pub_{run}_*")
        keys = admin.get(f"{url}/_security/api_key", params={"owner": "true"}).json()
        ids = [k["id"] for k in keys.get("api_keys", []) if not k.get("invalidated")
               and f"pub_{run}_" in k.get("name", "")]
        if ids:
            admin.request("DELETE", f"{url}/_security/api_key", content=json.dumps({"ids": ids}),
                          headers={"Content-Type": "application/json"})


def test_profiles_change_only_when_their_meaning_changes():
    """Telemetry is polled continuously; a profile whose counts move is not re-sent, a change of meaning is."""
    from masterblaster.publish.records import PROFILE_VOLATILE, Record

    def profile(count, unexpected, crit="standard"):
        return Record("identity_profile:x", "identity_profile", "active", {
            "type": "identity_profile", "value": "jdoe", "criticality": crit,
            "summary": f"jdoe: {count} hosts in 30 days", "guidance": f"Seen on {count} hosts.",
            "observed": {"privileged": False, "summary": f"authenticated to {count} host(s)"},
            "blast": {"count": count, "excluded_count": 1, "items": [f"ws{i} (n={count})" for i in range(3)],
                      "summary": f"{count} hosts", "unexpected": unexpected, "unexpected_count": len(unexpected)}},
            {"related": {"user": ["jdoe"]}}, PROFILE_VOLATILE)
    base = profile(5, []).fingerprint
    assert profile(9, []).fingerprint == base                     # only counts moved: not a change
    assert profile(9, ["dc01"]).fingerprint != base               # a new unexpected host: a change
    assert profile(5, [], "critical").fingerprint != base         # criticality: a change
    assert profile(5, []).fields["blast"]["count"] == 5           # counts are still sent when it is sent


