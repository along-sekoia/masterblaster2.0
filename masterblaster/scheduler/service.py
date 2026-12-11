"""The scheduler (docs/SCHEDULER.md): runs each job when it is due, never on a poll.

Jobs (``scheduled_job``, one row each):
- ``collect:<customer>``    the customer's context: telemetry streams and SIEM alerts (machine/collect.py)
- ``directory:<source>``    a directory source's pull (BloodHound): posture snapshot -> changes (sources/service.py)
- ``publish:<customer>``    reconcile -> deliver -> verify (publish/engine.py)

The worker sleeps until the earliest ``next_run_at`` and wakes on a Postgres notification (``mb_jobs``) when a job
is moved (a user edit moves the customer's publish job to now; a finished collection does too) or configuration
changes (jobs are re-synced). Each job computes its own next run when it finishes (6-hour context interval, an
outbox retry, a time-bound rule starting, ...).

Error handling and fail-over:
- **Lease.** A worker claims a due job with ``FOR UPDATE SKIP LOCKED`` and a lease it renews while running; several
  workers never run the same job. If a worker stops (crash, restart, host lost), its lease expires and the job is
  claimed again: it resumes.
- **Resume.** Jobs save their SIEM / directory answers as checkpoints while running (scheduler/checkpoint.py): a
  resumed job skips what it already read, e.g. a SOL query stopped on page 3 continues on page 4.
- **Retry.** A failed job retries with back-off (1, 2, 4, 8, then every 15 minutes), never gives up, and keeps its
  last error visible. Transient SIEM / directory errors are retried inline first (connectors).
- **Time slices.** A collection run stops starting new windows after ``SLICE`` and re-queues itself behind the
  others, so one long backfill never holds every other customer.
- **Isolation.** ``MB_WORKER_TENANT`` (a tenant id) makes a worker claim only that tenant's jobs: one worker per
  tenant keeps a slow or failing tenant away from the others.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import socket
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import bindparam, delete, func, select, text, update
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer, Tenant
from masterblaster.core.secrets import SecretBox
from masterblaster.core.tenancy import connector_for

from . import checkpoint
from .models import JobRun, ScheduledJob

log = logging.getLogger("masterblaster.scheduler")


def _env(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


LEASE = timedelta(seconds=_env("MB_JOB_LEASE_SECONDS", 120))     # a stopped worker's job is taken over after this
HEARTBEAT = LEASE / 4
SLICE = timedelta(seconds=_env("MB_JOB_SLICE_SECONDS", 300))     # a collection run starts no new window after this
JOB_TIMEOUT = timedelta(seconds=_env("MB_JOB_TIMEOUT_SECONDS", 3600))
MAX_SLEEP = timedelta(hours=1)        # a safety re-check if a notification is ever lost; not the mechanism
DEGRADED_SLEEP = timedelta(minutes=1)  # while the notification connection is down
DEFAULT_INTERVAL = timedelta(hours=6)
CHANNEL = "mb_jobs"
RUN_RETENTION = timedelta(days=30)


def backoff(attempts: int) -> timedelta:
    """1, 2, 4, 8 minutes, then every 15 minutes: a failing job keeps retrying, never faster."""
    # Cap the exponent first: 2 ** attempts minutes overflows timedelta after ~40 failures.
    return min(timedelta(minutes=2 ** min(max(attempts - 1, 0), 4)), timedelta(minutes=15))


class JobFailed(RuntimeError):
    """A job ran but did not succeed (its own error is in the message): retried with back-off."""


@dataclass
class JobEnv:
    """What a job runs with. Factories default to the real connector / directory client (tests pass fakes)."""
    engine: AsyncEngine
    box: SecretBox
    connector_factory: Any = None         # tenant -> connector
    client_factory: Any = None            # directory source id -> client

    def connector(self, tenant: Tenant):
        return (self.connector_factory or (lambda t: connector_for(t, self.box)))(tenant)


@dataclass
class Claimed:
    job_key: str
    kind: str
    customer_id: uuid.UUID
    tenant_id: uuid.UUID
    source_id: uuid.UUID | None
    resumed: bool                 # taken over from a worker whose lease expired


# --- the job list --------------------------------------------------------------------------------------------------
async def sync_jobs(engine: AsyncEngine, *, now: datetime | None = None) -> dict[str, int]:
    """Make the schedule match the configuration: a collect job per customer with collection on, a directory job per
    enabled source, a publish job per sendable customer. New jobs are due now; jobs no longer wanted are removed.
    Collect jobs of every customer are moved to now as well (a tenant's interval may have changed: each recomputes
    its next run, reading the SIEM only for streams that are due)."""
    from masterblaster.publish.engine import sendable_customers  # noqa: PLC0415 - publish imports the collector
    from masterblaster.sources.models import CustomerSource  # noqa: PLC0415
    now = now or datetime.now(UTC)
    async with scoped_session(engine, all_customers=True) as s:
        want: dict[str, dict[str, Any]] = {}
        for c in (await s.scalars(select(Customer).where(Customer.collect_enabled.is_(True)))).all():
            want[f"collect:{c.id}"] = {"kind": "collect", "customer_id": c.id, "tenant_id": c.tenant_id}
        rows = (await s.execute(select(CustomerSource, Customer.tenant_id).join(
            Customer, Customer.id == CustomerSource.customer_id).where(CustomerSource.enabled.is_(True)))).all()
        for src, tenant_id in rows:
            want[f"directory:{src.id}"] = {"kind": "directory", "customer_id": src.customer_id,
                                           "tenant_id": tenant_id, "source_id": src.id}
        for c, t, _dest in await sendable_customers(s):
            want[f"publish:{c.id}"] = {"kind": "publish", "customer_id": c.id, "tenant_id": t.id}
        have = set((await s.scalars(select(ScheduledJob.job_key))).all())
        for key in have - set(want):
            await s.execute(delete(ScheduledJob).where(ScheduledJob.job_key == key))
        for key in set(want) - have:
            await s.execute(insert(ScheduledJob).values(job_key=key, next_run_at=now, **want[key])
                            .on_conflict_do_nothing())
        await s.execute(update(ScheduledJob).where(ScheduledJob.kind == "collect", ScheduledJob.status == "idle",
                                                   ScheduledJob.next_run_at > now).values(next_run_at=now))
    return {"jobs": len(want), "added": len(set(want) - have), "removed": len(have - set(want))}


async def run_now(engine: AsyncEngine, job_key: str) -> bool:
    """Move a job to now ("Run now", a re-collection): the worker is woken by the notification."""
    async with scoped_session(engine, all_customers=True) as s:
        res = await s.execute(update(ScheduledJob).where(ScheduledJob.job_key == job_key)
                              .values(next_run_at=func.now()))
        return bool(res.rowcount)


async def _move_publish(engine: AsyncEngine, customer_id: uuid.UUID) -> None:
    async with scoped_session(engine, all_customers=True) as s:
        await s.execute(update(ScheduledJob).where(ScheduledJob.job_key == f"publish:{customer_id}",
                                                   ScheduledJob.next_run_at > func.now())
                        .values(next_run_at=func.now()))


# --- claiming and finishing ------------------------------------------------------------------------------------------
_CLAIM = text("""
    UPDATE scheduled_job j SET status = 'running', lease_owner = :owner,
           lease_until = now() + make_interval(secs => :lease), last_started_at = now(),
           resumed = j.resumed + CASE WHEN j.status = 'running' THEN 1 ELSE 0 END
      FROM (SELECT job_key, status AS was FROM scheduled_job
             WHERE ((status = 'idle' AND next_run_at <= now()) OR (status = 'running' AND lease_until < now()))
               AND (CAST(:tenant AS uuid) IS NULL OR tenant_id = CAST(:tenant AS uuid))
               AND (CAST(:kind AS text) IS NULL OR kind = CAST(:kind AS text))
             ORDER BY next_run_at LIMIT :limit FOR UPDATE SKIP LOCKED) due
     WHERE j.job_key = due.job_key
 RETURNING j.job_key, j.kind, j.customer_id, j.tenant_id, j.source_id, due.was""")


async def claim(engine: AsyncEngine, owner: str, limit: int, *, tenant_id: uuid.UUID | None = None,
                kind: str | None = None) -> list[Claimed]:
    """Take up to ``limit`` due jobs: idle ones whose time has come, and running ones whose lease expired (their
    worker stopped: they are taken over and resume from their checkpoints)."""
    if limit <= 0:
        return []
    params: dict[str, Any] = {"owner": owner, "lease": LEASE.total_seconds(), "limit": limit, "tenant": tenant_id,
                              "kind": kind}
    sql = _CLAIM.bindparams(bindparam("tenant", type_=PgUUID(as_uuid=True)))
    async with scoped_session(engine, all_customers=True) as s:
        rows = (await s.execute(sql, params)).all()
    return [Claimed(r[0], r[1], r[2], r[3], r[4], r[5] == "running") for r in rows]


async def _renew(engine: AsyncEngine, job_key: str, owner: str) -> bool:
    async with scoped_session(engine, all_customers=True) as s:
        res = await s.execute(update(ScheduledJob).where(ScheduledJob.job_key == job_key,
                                                         ScheduledJob.lease_owner == owner)
                              .values(lease_until=func.now() + LEASE))
        return bool(res.rowcount)


async def _finish(engine: AsyncEngine, job: Claimed, owner: str, *, next_run: datetime, error: str | None,
                  result: dict | None, started: datetime | None = None) -> None:
    now = datetime.now(UTC)
    values: dict[str, Any] = {"status": "idle", "lease_owner": None, "lease_until": None, "last_finished_at": now,
                              "next_run_at": next_run, "last_result": result}
    if error:
        values.update(last_error=error[:2000], attempts=ScheduledJob.attempts + 1)
    else:
        values.update(last_error=None, attempts=0, last_success_at=now)
    async with scoped_session(engine, all_customers=True) as s:
        res = await s.execute(update(ScheduledJob).where(ScheduledJob.job_key == job.job_key,
                                                         ScheduledJob.lease_owner == owner).values(**values))
        if res.rowcount and started is not None:            # the run's history (measurement; 30 days kept)
            s.add(JobRun(job_key=job.job_key, kind=job.kind, customer_id=job.customer_id, started_at=started,
                         finished_at=now, seconds=round((now - started).total_seconds(), 2), ok=not error,
                         error=(error or None) and error[:2000], result=result))


# --- the jobs ------------------------------------------------------------------------------------------------------
async def _load(engine: AsyncEngine, job: Claimed) -> tuple[Customer, Tenant]:
    async with scoped_session(engine, all_customers=True) as s:
        customer = await s.get(Customer, job.customer_id)
        tenant = await s.get(Tenant, job.tenant_id)
    if customer is None or tenant is None:
        raise JobFailed("customer or tenant no longer exists")
    return customer, tenant


async def next_collect_at(engine: AsyncEngine, connector, customer: Customer, result, now: datetime) -> datetime:
    """The earliest moment one of the customer's streams is due again: now while a stream has work left (a backlog,
    a time slice ended), 15 minutes after a stream's failure, else its last run plus its interval (the context
    interval, longer for a stream that keeps finding nothing: ``collect.stream_interval``)."""
    from masterblaster.machine.collect import ALERT_STREAM, ERROR_RETRY, STREAMS, stream_interval  # noqa: PLC0415
    from masterblaster.machine.models import TelemetryWatermark  # noqa: PLC0415
    keys = [str(s) for s in STREAMS if result.modes.get(str(s)) != "unavailable"]
    if ALERT_STREAM in result.modes:
        keys.append(ALERT_STREAM)
    if result.more:
        return now
    async with scoped_session(engine, customer_ids=[customer.id]) as s:
        wms = {w.stream: w for w in (await s.scalars(select(TelemetryWatermark).where(
            TelemetryWatermark.customer_id == customer.id))).all()}
    times = []
    for key in keys:
        wm = wms.get(key)
        if wm is None or wm.last_run is None:
            return now
        try:
            caught_up = json.loads(wm.cursor or "{}").get("caught_up", True)
        except (ValueError, AttributeError):
            caught_up = True
        if not caught_up:
            return now
        every = stream_interval(connector, wm.cursor) or DEFAULT_INTERVAL
        times.append(wm.last_run + (min(every, ERROR_RETRY) if wm.last_error else every))
    return max(min(times), now) if times else now + DEFAULT_INTERVAL


async def _run_collect_many(env: JobEnv, jobs: list[Claimed]) -> list[tuple[datetime, str | None, dict]]:
    """Collect jobs of one tenant together: their customers' streams read each window with one query per spec for
    all of them (collect.collect_customers). Each job keeps its own outcome and next run."""
    from masterblaster.machine.collect import collect_customers  # noqa: PLC0415
    engine = env.engine
    loaded = [await _load(engine, j) for j in jobs]
    customers = [c for c, _t in loaded]
    connector = env.connector(loaded[0][1])
    started = time.monotonic()
    res = await collect_customers(engine, connector, customers, job_keys={j.customer_id: j.job_key for j in jobs},
                                  deadline=started + SLICE.total_seconds())
    stats_fn = getattr(connector, "query_stats", None)
    stats = stats_fn() if callable(stats_fn) else {}
    out = []
    for _job, customer in zip(jobs, customers, strict=True):
        r = res[customer.id]
        if r.ran:
            await _move_publish(engine, customer.id)      # its context may have changed: publish now
        nxt = await next_collect_at(engine, connector, customer, r, datetime.now(UTC))
        summary = {"records": r.records, "modes": r.modes, "more": r.more, "waiting": r.waiting,
                   "seconds": round(time.monotonic() - started, 1), "batch": len(jobs), "queries": stats}
        # a failing stream is recorded on its watermark and retried on its own schedule (next_collect_at); the job
        # itself ran, and its errors stay visible on the job
        out.append((nxt, "; ".join(r.errors)[:2000] or None, summary))
    return out


async def _run_collect(env: JobEnv, job: Claimed) -> tuple[datetime, str | None, dict]:
    return (await _run_collect_many(env, [job]))[0]


async def _run_directory(env: JobEnv, job: Claimed) -> tuple[datetime, str | None, dict]:
    from masterblaster.sources.service import context_interval, run_source  # noqa: PLC0415
    engine = env.engine
    _customer, tenant = await _load(engine, job)
    client = env.client_factory(job.source_id) if env.client_factory else None
    res = await run_source(engine, env.box, job.source_id, job_key=job.job_key, client=client)
    if res.error:
        raise JobFailed(res.error)
    await _move_publish(engine, job.customer_id)
    return datetime.now(UTC) + context_interval(tenant.settings), None, {"changes": res.changes,
                                                                        "stats": res.stats}


async def _run_publish(env: JobEnv, job: Claimed) -> tuple[datetime, str | None, dict]:
    from masterblaster.publish.engine import next_run_at, publish_customer  # noqa: PLC0415
    engine = env.engine
    _customer, tenant = await _load(engine, job)
    res = await publish_customer(engine, env.box, job.customer_id, connector_factory=env.connector_factory)
    if res.errors:
        raise JobFailed("; ".join(res.errors))
    now = datetime.now(UTC)
    async with scoped_session(engine, all_customers=True) as s:
        nxt = await next_run_at(s, job.customer_id, tenant.settings, now)
    rec = next(iter(res.reconciled.values()), None)
    return nxt, None, {"queued": rec.queued if rec else 0, "revoked": rec.revoked if rec else 0,
                       "snapshot": rec.snapshot_id if rec else None, "delivered": res.delivered,
                       "failed_batches": res.failed_batches, "verified": res.verified}


RUNNERS = {"collect": _run_collect, "directory": _run_directory, "publish": _run_publish}
BATCH_RUNNERS = {"collect": _run_collect_many}        # kinds whose due jobs of one tenant run together
BATCH = max(1, int(_env("MB_COLLECT_BATCH", 50)))   # customers per batch


async def run_job(env: JobEnv, job: Claimed, owner: str) -> None:
    """Run one claimed job (``run_jobs`` for one)."""
    await run_jobs(env, [job], owner)


async def run_jobs(env: JobEnv, jobs: list[Claimed], owner: str) -> None:
    """Run claimed jobs of one kind (several: a tenant's batch): renew their leases while they run, then record each
    outcome and next run (on failure: back-off). Never raises (except on shutdown, after handing the jobs back)."""
    engine = env.engine
    started = datetime.now(UTC)

    async def heartbeat():
        while True:
            await asyncio.sleep(HEARTBEAT.total_seconds())
            for job in jobs:
                if not await _renew(engine, job.job_key, owner):
                    log.warning("job %s: lease lost (taken over elsewhere)", job.job_key)
    beat = asyncio.create_task(heartbeat())
    for job in jobs:
        if job.resumed:
            log.info("job %s: resuming (its previous worker stopped mid-run)", job.job_key)
    outcomes: list[tuple[datetime, str | None, dict]] | None = None
    error = None
    try:
        if len(jobs) == 1:
            outcomes = [await asyncio.wait_for(RUNNERS[jobs[0].kind](env, jobs[0]),
                                               timeout=JOB_TIMEOUT.total_seconds())]
        else:
            outcomes = await asyncio.wait_for(BATCH_RUNNERS[jobs[0].kind](env, jobs),
                                              timeout=JOB_TIMEOUT.total_seconds())
    except asyncio.CancelledError:                # shutdown: hand the jobs back at once, resumable
        for job in jobs:
            await _finish(engine, job, owner, next_run=datetime.now(UTC), error="interrupted by shutdown",
                          result=None)
        raise
    except Exception as exc:  # noqa: BLE001 - recorded on the jobs; retried with back-off
        error = f"{type(exc).__name__}: {str(exc)[:1500]}"
        log.warning("job(s) %s failed: %s", ", ".join(j.job_key for j in jobs), error)
    finally:
        beat.cancel()
    if outcomes is None:
        for job in jobs:
            async with scoped_session(engine, all_customers=True) as s:
                attempts = (await s.scalar(select(ScheduledJob.attempts)
                                           .where(ScheduledJob.job_key == job.job_key)) or 0) + 1
            await _finish(engine, job, owner, next_run=datetime.now(UTC) + backoff(attempts), error=error,
                          result=None, started=started)
        return
    for job, (nxt, err, result) in zip(jobs, outcomes, strict=True):
        await _finish(engine, job, owner, next_run=nxt, error=err, result=json.loads(json.dumps(result, default=str)),
                      started=started)
        log.info("job %s done: next %s%s", job.job_key, nxt.isoformat(timespec="seconds"),
                 f" ({err[:200]})" if err else "")


# --- the loop ------------------------------------------------------------------------------------------------------
async def _next_wake(engine: AsyncEngine, owner: str, tenant_id: uuid.UUID | None) -> datetime | None:
    """The earliest due job (idle), or the earliest expiring lease of another worker (to take it over)."""
    q_idle = select(func.min(ScheduledJob.next_run_at)).where(ScheduledJob.status == "idle")
    q_lease = select(func.min(ScheduledJob.lease_until)).where(ScheduledJob.status == "running",
                                                              ScheduledJob.lease_owner != owner)
    if tenant_id:
        q_idle = q_idle.where(ScheduledJob.tenant_id == tenant_id)
        q_lease = q_lease.where(ScheduledJob.tenant_id == tenant_id)
    async with scoped_session(engine, all_customers=True) as s:
        times = [t for t in (await s.scalar(q_idle), await s.scalar(q_lease)) if t]
    return min(times) if times else None


def _dsn(url: str) -> str:
    return url.replace("postgresql+asyncpg://", "postgresql://", 1)


class Scheduler:
    def __init__(self, engine: AsyncEngine, box: SecretBox, database_url: str, *, concurrency: int = 4,
                 tenant_id: uuid.UUID | None = None, owner: str | None = None, connector_factory=None,
                 client_factory=None):
        self.engine, self.box, self.url = engine, box, database_url
        self.env = JobEnv(engine, box, connector_factory, client_factory)
        self.concurrency, self.tenant_id = max(1, concurrency), tenant_id
        self.owner = owner or f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:6]}"
        self.wake = asyncio.Event()
        self.needs_sync = True
        self.running: dict[str, asyncio.Task] = {}
        self._listen = None

    def _notified(self, _conn, _pid, _channel, payload: str) -> None:
        if payload == "sync":
            self.needs_sync = True
        self.wake.set()

    async def _ensure_listening(self) -> bool:
        if self._listen is not None and not self._listen.is_closed():
            return True
        try:
            import asyncpg  # noqa: PLC0415
            self._listen = await asyncpg.connect(_dsn(self.url))
            await self._listen.add_listener(CHANNEL, self._notified)
            self.needs_sync = True             # anything may have changed while not listening
            return True
        except Exception as exc:  # noqa: BLE001 - degraded: re-check every minute until it reconnects
            log.warning("scheduler: cannot listen for notifications (%s); re-checking every minute", exc)
            self._listen = None
            return False

    async def tick(self) -> None:
        """One scheduling step: re-sync the job list if asked, start what is due (up to the free slots)."""
        if self.needs_sync:
            self.needs_sync = False
            stats = await sync_jobs(self.engine)
            purged = await checkpoint.purge_stale(self.engine)
            async with scoped_session(self.engine, all_customers=True) as s:   # run history: 30 days
                await s.execute(delete(JobRun).where(JobRun.finished_at < datetime.now(UTC) - RUN_RETENTION))
            log.info("scheduler: %s job(s) (%s added, %s removed)%s", stats["jobs"], stats["added"],
                     stats["removed"], f", {purged} stale checkpoint(s) purged" if purged else "")
        free = self.concurrency - len(self.running)
        claimed = await claim(self.engine, self.owner, free, tenant_id=self.tenant_id)
        units: dict[tuple, list[Claimed]] = {}
        for job in claimed:                  # a tenant's due collect jobs run as one batch (one slot)
            key = (job.kind, job.tenant_id) if job.kind in BATCH_RUNNERS else (job.kind, job.job_key)
            units.setdefault(key, []).append(job)
        for (kind, scope), jobs in units.items():
            if kind in BATCH_RUNNERS and len(jobs) < BATCH:
                jobs += await claim(self.engine, self.owner, BATCH - len(jobs), tenant_id=scope, kind=kind)
            for i in range(0, len(jobs), BATCH):
                part = jobs[i:i + BATCH]
                name = part[0].job_key if len(part) == 1 else f"{kind}:batch:{scope}:{i}"
                task = asyncio.create_task(run_jobs(self.env, part, self.owner), name=name)
                self.running[name] = task
                task.add_done_callback(lambda t, k=name: (self.running.pop(k, None), self.wake.set()))

    async def run(self, stop: asyncio.Event) -> None:
        log.info("scheduler started (%s, up to %s job(s) at a time%s)", self.owner, self.concurrency,
                 f", tenant {self.tenant_id}" if self.tenant_id else "")
        try:
            while not stop.is_set():
                listening = await self._ensure_listening()
                self.wake.clear()
                try:
                    await self.tick()
                except Exception:  # noqa: BLE001 - keep scheduling; the error is logged
                    log.exception("scheduler step failed")
                    await asyncio.sleep(5)
                    continue
                cap = MAX_SLEEP if listening else DEGRADED_SLEEP
                if len(self.running) >= self.concurrency:
                    timeout = cap.total_seconds()             # full: woken when a job finishes
                else:
                    nxt = await _next_wake(self.engine, self.owner, self.tenant_id)
                    timeout = (min(max((nxt - datetime.now(UTC)).total_seconds(), 0.0), cap.total_seconds())
                               if nxt else cap.total_seconds())
                if timeout > 0:
                    waiters = [asyncio.create_task(self.wake.wait()), asyncio.create_task(stop.wait())]
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
                    for w in waiters:
                        w.cancel()
        finally:
            for task in list(self.running.values()):
                task.cancel()                          # each hands its job back (resumable) as it stops
            if self.running:
                await asyncio.gather(*self.running.values(), return_exceptions=True)
            if self._listen is not None:
                with contextlib.suppress(Exception):
                    await self._listen.close()
            log.info("scheduler stopped")
