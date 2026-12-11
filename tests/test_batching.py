"""Efficiency (docs/SCHEDULER.md, "Efficiency"): a tenant's customers collected together share one SIEM query per
spec and window, split back per customer, with exactly the facts each would get alone; the scheduler runs a
tenant's due collect jobs as one batch and records every run."""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from masterblaster.connectors.sekoia import summaries
from masterblaster.core import tenancy
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer
from masterblaster.machine import collect
from masterblaster.machine.models import (
    HostProcessSeen,
    HostUserSeen,
    IdentityGroupChange,
    IdentityPlatformSeen,
    TelemetryWatermark,
)
from masterblaster.scheduler import service as sched
from masterblaster.scheduler.models import JobRun, ScheduledJob
from tests.test_scheduler import recent_events
from tests.test_summaries import FakeSekoia, sekoia

SYSTEM = Actor.system("test")


async def _tenant(engines, box, ids: list[str]) -> list[Customer]:
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"T-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                             settings={"customers": ",".join(ids)})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customers = (await s.scalars(select(Customer).where(Customer.tenant_id == tenant.id)
                                     .order_by(Customer.external_id))).all()
        for c in customers:
            c.collect_enabled = True
    return list(customers)


def _events_for(community: str, part: str) -> list[dict]:
    """Different data per customer: everything, endpoint only, identity only."""
    evs = recent_events()
    if part == "endpoint":
        evs = [e for e in evs if not e.get("azuread.category") and not e.get("office365.record_type")]
    elif part == "identity":
        evs = [e for e in evs if e.get("azuread.category") or e.get("office365.record_type")]
    return [{**e, summaries.CUSTOMER_FIELD: community} for e in evs]


async def _facts(engines, customer_id) -> tuple:
    out = []
    async with scoped_session(engines["app"], customer_ids=[customer_id]) as s:
        for model, col in ((HostProcessSeen, HostProcessSeen.exec_count), (IdentityPlatformSeen,
                           IdentityPlatformSeen.count), (HostUserSeen, HostUserSeen.event_count),
                           (IdentityGroupChange, IdentityGroupChange.added)):
            out.append(tuple((await s.execute(select(func.count(), func.coalesce(func.sum(col), 0))
                                              .where(model.customer_id == customer_id))).one()))
    return tuple(out)


async def test_a_batch_gives_each_customer_exactly_its_own_facts_with_fewer_queries(engines, box):
    parts = ("all", "endpoint", "identity")
    batch = await _tenant(engines, box, ["b1", "b2", "b3"])
    alone = await _tenant(engines, box, ["s1", "s2", "s3"])
    fake = FakeSekoia([e for c, p in zip(("b1", "b2", "b3"), parts, strict=True) for e in _events_for(c, p)]
                      + [e for c, p in zip(("s1", "s2", "s3"), parts, strict=True) for e in _events_for(c, p)])
    together = sekoia(fake)
    res = await collect.collect_customers(engines["app"], together, batch)
    assert not any(r.errors for r in res.values())
    separate_runs = 0
    for c in alone:
        conn = sekoia(fake)
        r = await collect.collect_customer(engines["app"], conn, c)
        assert not r.errors
        separate_runs += conn.query_stats().get("sol_runs", 0)
    for b, s in zip(batch, alone, strict=True):
        assert await _facts(engines, b.id) == await _facts(engines, s.id), b.external_id
    assert (await _facts(engines, batch[0].id))[0][0] > 0 and (await _facts(engines, batch[2].id))[0][0] == 0
    batched_runs = together.query_stats()["sol_runs"]
    assert batched_runs < separate_runs                                    # one query for all, not one each
    async with scoped_session(engines["app"], customer_ids=[c.id for c in batch]) as s:
        positions = {(w.customer_id, w.stream): w.cursor for w in (await s.scalars(select(TelemetryWatermark))).all()
                     if w.stream == "sign_in"}
    assert len({json.loads(v)["since"] for v in positions.values()}) == 1   # aligned: the next batch reads together


async def test_scheduler_runs_a_tenants_due_collect_jobs_as_one_batch(engines, box):
    customers = await _tenant(engines, box, ["j1", "j2", "j3"])
    fake = FakeSekoia([e for c in ("j1", "j2", "j3") for e in _events_for(c, "all")])
    conn = sekoia(fake)
    await sched.sync_jobs(engines["app"])
    s = sched.Scheduler(engines["app"], box, engines["app"].url.render_as_string(hide_password=False),
                        concurrency=1, tenant_id=customers[0].tenant_id, owner="batch-test",
                        connector_factory=lambda t: conn)
    s.needs_sync = False
    await s.tick()
    assert len(s.running) == 1                                             # one slot, three customers
    await next(iter(s.running.values()))
    async with scoped_session(engines["app"], all_customers=True) as db:
        jobs = (await db.scalars(select(ScheduledJob).where(ScheduledJob.kind == "collect"))).all()
        runs = (await db.scalars(select(JobRun))).all()
    assert len(jobs) == 3 and all(j.status == "idle" and j.last_result["batch"] == 3 for j in jobs)
    assert all(j.next_run_at > datetime.now(UTC) + timedelta(hours=5) for j in jobs)
    assert len(runs) == 3 and all(r.ok and r.result["queries"]["sol_runs"] > 0 for r in runs)


def test_windows_adapt_and_line_up():
    assert collect._next_span(timedelta(days=1), splits=0, rows=10) == timedelta(days=2)       # quiet: bigger
    assert collect._next_span(timedelta(days=4), splits=0, rows=10) == timedelta(days=7)       # at most a week
    assert collect._next_span(timedelta(days=1), splits=2, rows=10) == timedelta(hours=12)     # split: smaller
    assert collect._next_span(timedelta(hours=1), splits=1, rows=10) == timedelta(hours=1)     # at least an hour
    assert collect._next_span(timedelta(days=1), splits=0, rows=5000) == timedelta(days=1)
    t = datetime(2026, 11, 23, 10, 7, 33, tzinfo=UTC)
    assert collect._aligned(t) == datetime(2026, 11, 23, 10, 0, tzinfo=UTC)
