"""The scheduler (docs/SCHEDULER.md): jobs run when due (no polling), a stopped run resumes from its checkpoints
instead of starting over, failures back off, a stopped worker's jobs are taken over, edits and timed events move
publishing, and the loop wakes on database notifications."""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import asyncpg
import httpx
from sqlalchemy import func, select, update

from masterblaster.business import services as svc
from masterblaster.connectors.fake.connector import FakeConnector
from masterblaster.connectors.sekoia import summaries
from masterblaster.core import tenancy
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer
from masterblaster.machine.models import HostProcessSeen, IdentityPlatformSeen, TelemetryWatermark
from masterblaster.scheduler import service as sched
from masterblaster.scheduler.models import JobCheckpoint, ScheduledJob
from masterblaster.sources import bloodhound as bh
from tests.test_posture import mock_bloodhound
from tests.test_publish import _world as publish_world
from tests.test_summaries import NOW, FakeSekoia, iso, make_events, sekoia, ts

SYSTEM = Actor.system("test")


def recent_events() -> list[dict]:
    """The collector tests' events, moved to the last two days (scheduled jobs run on the real clock)."""
    shift = datetime.now(UTC) - timedelta(minutes=10) - NOW
    return [{**e, "timestamp": iso(ts(e["timestamp"]) + shift)} for e in make_events()]


async def _customer(engines, box, label: str, *, collect: bool = True):
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = await tenancy.create_tenant(s, box, SYSTEM, name=f"T-{uuid.uuid4().hex[:6]}", siem_type="fake",
                                             settings={"customers": label})
        await tenancy.sync_customers(s, box, SYSTEM, tenant)
        customer = await s.scalar(select(Customer).where(Customer.tenant_id == tenant.id))
        customer.collect_enabled = collect
    return tenant, customer


async def _job(engines, key: str) -> ScheduledJob:
    async with scoped_session(engines["app"], all_customers=True) as s:
        return await s.get(ScheduledJob, key)


async def _due_now(engines, key: str) -> None:
    async with scoped_session(engines["app"], all_customers=True) as s:
        await s.execute(update(ScheduledJob).where(ScheduledJob.job_key == key).values(next_run_at=func.now()))


async def _run(env, engines, tenant, kind: str, owner: str = "w1") -> sched.Claimed:
    """Claim the tenant's due jobs, run the one of this kind, hand the others back untouched."""
    claimed = await sched.claim(engines["app"], owner, 10, tenant_id=tenant.id)
    jobs = [j for j in claimed if j.kind == kind]
    assert jobs, f"no {kind} job due"
    for other in claimed:
        if other is not jobs[0]:
            await sched._finish(engines["app"], other, owner, next_run=datetime.now(UTC), error=None, result=None)
    await sched.run_job(env, jobs[0], owner)
    return jobs[0]


class FlakySekoia(FakeSekoia):
    """Sekoia that goes down (every call answers 503) the first time a query is read past ``fail_at_offset`` rows,
    so that query stops half-read; records which run each page read belongs to and at which offset."""

    def __init__(self, events, fail_at_offset: int | None = None):
        super().__init__(events)
        self.fail_at, self.down, self.pages, self.posts = fail_at_offset, False, [], 0

    def handler(self, req):
        p = req.url.path
        is_page = req.method == "GET" and "/v1/notebooks/queries/runs/" in p
        if self.fail_at is not None and is_page and int(req.url.params.get("offset", 0)) >= self.fail_at:
            self.down, self.fail_at = True, None
        if self.down:
            return httpx.Response(503, json={})
        if is_page:
            self.pages.append((p.rsplit("/", 1)[-1], int(req.url.params.get("offset", 0))))
        if req.method == "POST" and p.endswith("/v1/notebooks/queries/runs"):
            self.posts += 1
        return super().handler(req)


async def _facts(engines, customer_id) -> tuple:
    async with scoped_session(engines["app"], customer_ids=[customer_id]) as s:
        procs = (await s.execute(select(func.count(), func.sum(HostProcessSeen.exec_count))
                                 .where(HostProcessSeen.customer_id == customer_id))).one()
        plats = (await s.execute(select(func.count(), func.sum(IdentityPlatformSeen.count))
                                 .where(IdentityPlatformSeen.customer_id == customer_id))).one()
    return tuple(procs), tuple(plats)


async def test_collect_job_resumes_mid_query_after_a_failure(engines, box, monkeypatch):
    """A collection run that dies on a page of a SOL query resumes on the next run where it stopped: finished
    queries are not asked again, the half-read query continues at its next page on the same run; the facts equal an
    uninterrupted collection, and nothing is left in the checkpoints."""
    monkeypatch.setattr(summaries, "PAGE", 5)                  # many pages per query
    tenant, customer = await _customer(engines, box, "resume")
    fake = FlakySekoia(recent_events(), fail_at_offset=10)
    conn = sekoia(fake)
    conn.retry_base = 0
    env = sched.JobEnv(engines["app"], box, connector_factory=lambda t: conn)
    await sched.sync_jobs(engines["app"])
    key = f"collect:{customer.id}"
    await _run(env, engines, tenant, "collect")
    job = await _job(engines, key)
    assert job.status == "idle" and "503" in (job.last_error or "")          # streams failed, recorded on the job
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        saved = (await s.scalars(select(JobCheckpoint).where(JobCheckpoint.customer_id == customer.id))).all()
    assert saved                                                              # finished work kept to resume from
    half = [c.data for c in saved if c.data.get("run") and not c.data.get("done") and c.data.get("rows")]
    assert half, "a query stopped half-read (some pages saved)"
    run_id, read = half[0]["run"], len(half[0]["rows"])

    fake.down, before = False, len(fake.pages)                                # Sekoia is back
    posts_before = fake.posts
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:   # the 15-minute retry has passed
        await s.execute(update(TelemetryWatermark).where(TelemetryWatermark.customer_id == customer.id)
                        .values(last_run=TelemetryWatermark.last_run - timedelta(minutes=16)))
    await _due_now(engines, key)
    await _run(env, engines, tenant, "collect")
    job = await _job(engines, key)
    assert job.last_error is None and job.attempts == 0
    resumed = [off for run, off in fake.pages[before:] if run == run_id]
    assert resumed and resumed[0] == read                                     # continued at its next page
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        assert not (await s.scalars(select(JobCheckpoint)
                                    .where(JobCheckpoint.customer_id == customer.id))).all()   # all committed

    t2, fresh = await _customer(engines, box, "fresh")                        # the same events, never interrupted
    clean = FlakySekoia(recent_events())
    conn2 = sekoia(clean)
    env2 = sched.JobEnv(engines["app"], box, connector_factory=lambda t: conn2)
    await sched.sync_jobs(engines["app"])
    await _run(env2, engines, t2, "collect")
    assert await _facts(engines, customer.id) == await _facts(engines, fresh.id)
    assert fake.posts - posts_before < clean.posts                            # the resumed run asked less
    job2 = await _job(engines, f"collect:{fresh.id}")
    assert job2.next_run_at > datetime.now(UTC) + timedelta(hours=5)          # caught up: next in the interval


async def test_failures_back_off_and_a_stopped_worker_is_taken_over(engines, box, monkeypatch):
    tenant, customer = await _customer(engines, box, "backoff")
    await sched.sync_jobs(engines["app"])
    key = f"collect:{customer.id}"

    async def broken(env, job):
        raise RuntimeError("SIEM unreachable")
    monkeypatch.setitem(sched.RUNNERS, "collect", broken)
    env = sched.JobEnv(engines["app"], box)
    for attempt, minutes in ((1, 1), (2, 2), (3, 4)):
        t0 = datetime.now(UTC)
        await _run(env, engines, tenant, "collect")
        job = await _job(engines, key)
        assert job.attempts == attempt and "SIEM unreachable" in job.last_error and job.status == "idle"
        wait = (job.next_run_at - t0).total_seconds()
        assert minutes * 60 - 5 <= wait <= minutes * 60 + 5                   # 1, 2, 4 minutes
        await _due_now(engines, key)
    assert sched.backoff(9) == timedelta(minutes=15)                          # never slower than every 15 minutes
    assert sched.backoff(10_000) == timedelta(minutes=15)                     # days of failures: no overflow

    claimed = await sched.claim(engines["app"], "worker-a", 5, tenant_id=tenant.id)
    assert [j.job_key for j in claimed] == [key] and not claimed[0].resumed
    assert await sched.claim(engines["app"], "worker-b", 5, tenant_id=tenant.id) == []   # held by its lease
    async with scoped_session(engines["app"], all_customers=True) as s:       # worker-a stops: its lease runs out
        await s.execute(update(ScheduledJob).where(ScheduledJob.job_key == key)
                        .values(lease_until=func.now() - timedelta(seconds=1)))
    taken = await sched.claim(engines["app"], "worker-b", 5, tenant_id=tenant.id)
    assert [j.job_key for j in taken] == [key] and taken[0].resumed
    job = await _job(engines, key)
    assert job.lease_owner == "worker-b" and job.resumed == 1
    async def ok(env, job):
        return datetime.now(UTC) + timedelta(hours=6), None, {}
    monkeypatch.setitem(sched.RUNNERS, "collect", ok)
    await sched.run_job(env, taken[0], "worker-a")                            # the old owner's outcome is ignored
    assert (await _job(engines, key)).lease_owner == "worker-b"
    await sched.run_job(env, taken[0], "worker-b")
    job = await _job(engines, key)
    assert job.status == "idle" and job.attempts == 0 and job.last_error is None


async def test_publish_job_follows_edits_and_timed_events(engines, box, monkeypatch):
    """Publishing runs when something can have changed what the customer publishes: its first run; a user edit (a
    database trigger moves the job to now and the worker is notified); the next time-bound event (computed)."""
    from masterblaster.publish import engine as eng
    monkeypatch.setattr(eng, "VERIFY_AFTER", timedelta(0))          # the snapshot is read back in the same run
    w = await publish_world(engines, box)
    fake = FakeConnector({"customers": "a,b"}, allow_writes=True)
    env = sched.JobEnv(engines["app"], box, connector_factory=lambda t: fake)
    await sched.sync_jobs(engines["app"])
    key = f"publish:{w['customer'].id}"
    assert (await _job(engines, f"publish:{w['other'].id}")) is None          # not sendable: no publish job
    await _run(env, engines, w["tenant"], "publish")
    job = await _job(engines, key)
    assert job.last_result["delivered"] == 7 and job.last_error is None and job.last_result["verified"]
    trip_ends = w["trip"].valid_until
    assert abs((job.next_run_at - trip_ends).total_seconds()) < 2            # the trip ending is the next event

    owner_url = engines["owner"].url.render_as_string(hide_password=False).replace("+asyncpg", "")
    listener = await asyncpg.connect(owner_url)
    heard: list[str] = []
    await listener.add_listener(sched.CHANNEL, lambda *a: heard.append(a[-1]))
    try:
        async with scoped_session(engines["app"], all_customers=True) as s:
            await svc.set_labels(s, w["ctx"], "host", w["dc"].id, {"notes": "primary DC"})   # a user edit
        await asyncio.sleep(0.3)
    finally:
        await listener.close()
    assert key in heard                                                       # the worker would wake now
    job = await _job(engines, key)
    assert job.next_run_at <= datetime.now(UTC)
    await _run(env, engines, w["tenant"], "publish")
    job = await _job(engines, key)
    assert job.last_result["queued"] == 1 and job.last_result["delivered"] == 1


async def test_directory_pull_resumes_after_a_failure(engines, box):
    """A BloodHound pull that fails half-way keeps the answers it read; the retry asks only for the rest."""
    from masterblaster.core.access import context_for, create_user
    from masterblaster.sources import service as sources
    tenant_row, customer = await _customer(engines, box, "bh", collect=False)
    async with scoped_session(engines["app"], all_customers=True) as s:
        admin = await create_user(s, SYSTEM, email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                  password=uuid.uuid4().hex, soc_role="admin")
    ctx = await context_for(engines["app"], admin)
    async with scoped_session(engines["app"], all_customers=True) as s:
        src = await sources.add_source(s, box, ctx, customer.id, kind="bloodhound_ce", name="BH",
                                       settings={"url": "http://bh.test", "token_id": "id", "token_key": "k" * 16})
    posture_world = {"customer": customer, "src": src}
    calls: list[str] = []
    down = {"after": 6}
    transport = mock_bloodhound(calls)

    def flaky(request):
        if down["after"] is not None and len(calls) >= down["after"]:
            return httpx.Response(503, json={})
        return transport.handle_request(request)

    def client(_source_id):
        c = bh.BloodHoundClient("http://bh.test", "id", "key", transport=httpx.MockTransport(flaky))
        c.retry_base = 0
        return c
    env = sched.JobEnv(engines["app"], box, client_factory=client)
    async with scoped_session(engines["app"], all_customers=True) as s:
        tenant = (await s.get(Customer, posture_world["customer"].id)).tenant_id
    await sched.sync_jobs(engines["app"])
    key = f"directory:{posture_world['src'].id}"
    first = [j for j in await sched.claim(engines["app"], "w", 10, tenant_id=tenant) if j.job_key == key]
    await sched.run_job(env, first[0], "w")
    job = await _job(engines, key)
    assert job.attempts == 1 and "503" in job.last_error
    async with scoped_session(engines["app"], all_customers=True) as s:
        saved = (await s.scalar(select(func.count()).select_from(JobCheckpoint)
                                .where(JobCheckpoint.job_key == key)))
    assert saved >= 4                                                         # the answers read before it failed

    down["after"], before = None, len(calls)
    await _due_now(engines, key)
    second = [j for j in await sched.claim(engines["app"], "w", 10, tenant_id=tenant) if j.job_key == key]
    await sched.run_job(env, second[0], "w")
    job = await _job(engines, key)
    assert job.last_error is None and job.last_result["stats"]["resumed_calls"] >= 4
    full = len(calls) - before + job.last_result["stats"]["resumed_calls"]
    assert len(calls) - before < full                                         # asked only for the rest
    assert job.next_run_at > datetime.now(UTC) + timedelta(hours=5)          # next pull: one context interval
    async with scoped_session(engines["app"], all_customers=True) as s:
        assert not await s.scalar(select(func.count()).select_from(JobCheckpoint).where(JobCheckpoint.job_key == key))


async def test_the_loop_sleeps_until_due_and_wakes_on_notifications(engines, box, monkeypatch, migrated):
    """No polling: the scheduler runs what is due, sleeps until the next job, and wakes when a job is moved."""
    tenant, customer = await _customer(engines, box, "loop")
    ran: list[str] = []

    async def quick(env, job):
        ran.append(job.job_key)
        return datetime.now(UTC) + timedelta(hours=6), None, {}
    monkeypatch.setitem(sched.RUNNERS, "collect", quick)
    url = engines["app"].url.render_as_string(hide_password=False)
    s = sched.Scheduler(engines["app"], box, url, concurrency=2, tenant_id=tenant.id, owner="loop-test")
    stop = asyncio.Event()
    task = asyncio.create_task(s.run(stop))
    try:
        for _ in range(50):
            if ran:
                break
            await asyncio.sleep(0.1)
        assert ran == [f"collect:{customer.id}"]                              # due at once: ran
        await asyncio.sleep(1)
        assert len(ran) == 1                                                  # next run in 6 hours: sleeping
        assert await sched.run_now(engines["app"], f"collect:{customer.id}")  # "run now" from elsewhere
        for _ in range(50):
            if len(ran) == 2:
                break
            await asyncio.sleep(0.1)
        assert len(ran) == 2                                                  # woken by the notification
    finally:
        stop.set()
        await asyncio.wait_for(task, 10)


async def test_watermarks_and_schedule_agree(engines, box):
    """next_collect_at: now while a stream is behind, else its last run plus the interval, sooner after a failure."""
    tenant, customer = await _customer(engines, box, "next")
    conn = sekoia(FakeSekoia([]))
    now = datetime.now(UTC)

    class Res:
        modes = {"sign_in": "native", "authentication": "native", "process_start": "native",
                 "network_connection": "native", "directory_change": "native"}
        more: list = []
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        for stream in Res.modes:
            s.add(TelemetryWatermark(customer_id=customer.id, stream=stream, last_count=0, last_run=now,
                                     cursor='{"mode": "native", "since": "x", "caught_up": true}'))
    nxt = await sched.next_collect_at(engines["app"], conn, customer, Res, now)
    assert abs((nxt - (now + timedelta(hours=6))).total_seconds()) < 1
    async with scoped_session(engines["app"], customer_ids=[customer.id]) as s:
        wm = await s.get(TelemetryWatermark, (customer.id, "sign_in"))
        wm.last_error = "boom"
    nxt = await sched.next_collect_at(engines["app"], conn, customer, Res, now)
    assert abs((nxt - (now + timedelta(minutes=15))).total_seconds()) < 1
    Res.more = ["sign_in"]
    assert await sched.next_collect_at(engines["app"], conn, customer, Res, now) == now


async def test_only_configuration_changes_resync_the_schedule(engines, box):
    """A source's run status (written by every pull) is not configuration: no re-sync. Turning it off is."""
    from masterblaster.core.access import context_for, create_user
    from masterblaster.sources import service as sources
    from masterblaster.sources.models import CustomerSource
    _tenant, customer = await _customer(engines, box, "cfg", collect=False)
    async with scoped_session(engines["app"], all_customers=True) as s:
        admin = await create_user(s, SYSTEM, email=f"a-{uuid.uuid4().hex[:6]}@example.com",
                                  password=uuid.uuid4().hex, soc_role="admin")
    ctx = await context_for(engines["app"], admin)
    async with scoped_session(engines["app"], all_customers=True) as s:
        src = await sources.add_source(s, box, ctx, customer.id, kind="bloodhound_ce", name="BH",
                                       settings={"url": "http://bh.test", "token_id": "id", "token_key": "k" * 16})
    owner_url = engines["owner"].url.render_as_string(hide_password=False).replace("+asyncpg", "")
    listener = await asyncpg.connect(owner_url)
    heard: list[str] = []
    await listener.add_listener(sched.CHANNEL, lambda *a: heard.append(a[-1]))
    try:
        async with scoped_session(engines["app"], all_customers=True) as s:
            await s.execute(update(CustomerSource).where(CustomerSource.id == src.id)
                            .values(last_run=func.now(), last_stats={"facts": 1}))
        await asyncio.sleep(0.3)
        assert "sync" not in heard                                            # a pull's status: no re-sync
        async with scoped_session(engines["app"], all_customers=True) as s:
            await s.execute(update(CustomerSource).where(CustomerSource.id == src.id).values(enabled=False))
        await asyncio.sleep(0.3)
        assert "sync" in heard                                                # configuration: re-sync
    finally:
        await listener.close()
