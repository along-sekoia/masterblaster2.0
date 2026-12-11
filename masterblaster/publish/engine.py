"""Publishing engine: reconcile -> outbox -> deliver -> verify.

Scheduled (2026-11-23, masterblaster/scheduler): each sendable customer has a publish job. It runs when something
can have changed what the customer publishes: its collection or directory pull finished (the job moves it to now),
a user edited something (an audit-log trigger moves it to now), or the time ``next_run_at`` computed after its last
run arrives (an outbox retry, a snapshot read-back, a time-bound rule or context item starting or ending, the weekly
snapshot, one context interval as a safety net). ``run_once`` publishes every sendable customer at once ("publish
now", tests).

- **Reconcile** (one transaction per customer): compare the customer's current records with ``published_record``; queue
a
  ``delta`` for every new or changed record (time-based transitions such as expiry change the state and therefore
  the fingerprint), a ``revoke`` for every record that disappeared, and the updated digest. A due **snapshot**
  (first send, then every ``MB_SNAPSHOT_DAYS``) queues the full state instead, ending with a marker event.
- **Deliver**: per customer, strictly in outbox order, in batches through the tenant's connector. Failures back off
  exponentially and block that customer's queue (order matters: the newest version must arrive last). At-least-once:
  a crash between sending and recording may resend a batch; versions make duplicates harmless.
- **Verify**: after a snapshot is fully delivered and ``MB_VERIFY_DELAY`` has passed, read back how many of its events
  the SIEM holds (``connector.count``) and record ok / missing / error.

Nothing is queued or sent unless the tenant's platform-writes gate AND its send switch are on, the customer is enabled
and it has a provisioned destination. The SIEM never calls back.
"""
from __future__ import annotations

import asyncio
import logging
import os
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from masterblaster.business.models import AccessRule, ContextItem
from masterblaster.connectors.base import Connector, Destination
from masterblaster.connectors.base import Customer as ConnectorCustomer
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer, Tenant
from masterblaster.core.secrets import SecretBox
from masterblaster.core.tenancy import connector_for

from .models import CustomerDestination, Outbox, PublishedRecord, SnapshotRun
from .records import RETAIN_ENDED, CustomerInfo, Record, collect, customer_info, marker_event, to_event

log = logging.getLogger("masterblaster.publish")


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


SNAPSHOT_EVERY = timedelta(days=_env_float("MB_SNAPSHOT_DAYS", 7))
VERIFY_AFTER = timedelta(seconds=_env_float("MB_VERIFY_DELAY_SECONDS", 120))
VERIFY_GIVE_UP = timedelta(minutes=_env_float("MB_VERIFY_GIVE_UP_MINUTES", 30))
OUTBOX_RETENTION = timedelta(days=_env_float("MB_OUTBOX_RETENTION_DAYS", 30))
BATCH = 200
ONCE = "posture_change:"        # records published once and never revoked (a revoke would re-trigger SIEM rules)
MAX_BACKOFF = timedelta(hours=1)

ConnectorFactory = Callable[[Tenant], Connector]


def backoff(attempts: int) -> timedelta:
    return min(timedelta(seconds=30 * 2 ** max(attempts - 1, 0)), MAX_BACKOFF)


def connector_customer(customer: Customer) -> ConnectorCustomer:
    return ConnectorCustomer(customer.external_id, customer.name, customer.parent_external_id,
                             dict(customer.attributes or {}))


@dataclass
class ReconcileResult:
    queued: int = 0
    revoked: int = 0
    snapshot_id: str | None = None


@dataclass
class TickResult:
    reconciled: dict[str, ReconcileResult] = field(default_factory=dict)
    delivered: int = 0
    failed_batches: int = 0
    verified: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    reasons: dict[str, str] = field(default_factory=dict)     # customer name -> why it was reconciled


async def next_run_at(session: AsyncSession, customer_id: uuid.UUID, tenant_settings: dict | None,
                      now: datetime) -> datetime:
    """When this customer's publish job must run again (the scheduler sleeps until then; edits and finished
    collections move it earlier through triggers / the collect job): the earliest of the next outbox retry, a
    snapshot awaiting read-back, the next time-bound rule / context item starting or ending, the weekly snapshot,
    and one context interval (a safety net: profile windows age out without any event)."""
    from masterblaster.sources.service import context_interval  # noqa: PLC0415 - sources imports the collector
    times = [now + context_interval(tenant_settings)]
    retry = await session.scalar(select(func.min(Outbox.next_attempt_at)).where(
        Outbox.customer_id == customer_id, Outbox.status == "pending"))
    if retry:
        times.append(retry)
    verify = await session.scalar(select(func.min(SnapshotRun.delivered_at)).where(
        SnapshotRun.customer_id == customer_id, SnapshotRun.delivered_at.is_not(None),
        SnapshotRun.verified_at.is_(None)))
    if verify:                                        # read back after the delay, then every delay until done
        times.append(max(verify + VERIFY_AFTER, now + VERIFY_AFTER / 2))
    snap = await session.scalar(select(func.max(SnapshotRun.started_at)).where(
        SnapshotRun.customer_id == customer_id))
    times.append(snap + SNAPSHOT_EVERY if snap else now)
    for model in (ContextItem, AccessRule):
        for col in (model.valid_from, model.valid_until):
            t = await session.scalar(select(func.min(col)).where(model.customer_id == customer_id, col > now))
            if t:
                times.append(t)
    return max(min(times), now)


async def _version(session: AsyncSession) -> int:
    return (await session.execute(text("SELECT nextval('mb_publish_version')"))).scalar_one()


def _queue(session: AsyncSession, customer_id: uuid.UUID, record_id: str, kind: str, payload: dict, now: datetime,
           snapshot_id: str | None = None) -> None:
    session.add(Outbox(customer_id=customer_id, record_id=record_id, kind=kind, payload=payload,
                       snapshot_id=snapshot_id,
                       created_at=now, next_attempt_at=now))


def _remember(published: dict[str, PublishedRecord], session, customer_id, rec: Record, version: int, event: dict,
              now: datetime) -> None:
    p = published.get(rec.record_id)
    if p is None:
        p = PublishedRecord(customer_id=customer_id, record_id=rec.record_id)
        session.add(p)
        published[rec.record_id] = p
    p.fingerprint, p.state, p.version, p.payload, p.revoked, p.changed_at = (
        rec.fingerprint, rec.state, version, event, False, now)


async def reconcile(session: AsyncSession, customer_id: uuid.UUID, now: datetime, *,
                    force_snapshot: bool = False, trigger: str = "schedule") -> ReconcileResult:
    info = await customer_info(session, customer_id)
    records = await collect(session, customer_id, now)
    published = {p.record_id: p for p in (await session.scalars(
        select(PublishedRecord).where(PublishedRecord.customer_id == customer_id))).all()}
    last_snapshot = await session.scalar(select(func.max(SnapshotRun.started_at))
                                         .where(SnapshotRun.customer_id == customer_id))
    if force_snapshot or last_snapshot is None or last_snapshot <= now - SNAPSHOT_EVERY:
        trig = trigger if force_snapshot else ("first" if last_snapshot is None else "schedule")
        return await _snapshot(session, info, records, published, now, trig)

    result = ReconcileResult()
    current = {r.record_id for r in records}
    for rid, p in sorted(published.items()):
        if rid.startswith(ONCE) and rid not in current:       # aged out: forget silently, never revoke
            await session.delete(p)
            continue
        if rid not in current and not p.revoked:
            version = await _version(session)
            event = to_event(None, info, version=version, sync_type="delta", now=now, revoke_of=p.payload)
            _queue(session, customer_id, rid, "revoke", event, now)
            p.revoked, p.version, p.state, p.changed_at = True, version, "revoked", now
            result.revoked += 1
    for rec in records:
        p = published.get(rec.record_id)
        if p is not None and not p.revoked and p.fingerprint == rec.fingerprint:
            continue
        version = await _version(session)
        event = to_event(rec, info, version=version, sync_type="delta", now=now)
        _queue(session, customer_id, rec.record_id, "digest" if rec.type == "digest" else "delta", event, now)
        _remember(published, session, customer_id, rec, version, event, now)
        result.queued += 1
    await session.execute(delete(PublishedRecord).where(          # tombstone retention
        PublishedRecord.customer_id == customer_id, PublishedRecord.revoked.is_(True),
        PublishedRecord.changed_at < now - RETAIN_ENDED))
    return result


async def _snapshot(session: AsyncSession, info: CustomerInfo, records: list[Record],
                    published: dict[str, PublishedRecord], now: datetime, trigger: str) -> ReconcileResult:
    snapshot_id = f"{now:%Y%m%dT%H%M%SZ}-{str(info.id)[:8]}"
    current = {r.record_id for r in records}
    # posture changes are sent once, when first detected: a snapshot never re-sends one the SIEM already has
    records = [r for r in records if not (r.type == "posture_change" and r.record_id in published)]
    # tombstones (revoked within retention, or vanished now) are re-announced so late readers see the revoke
    gone = [p for rid, p in sorted(published.items()) if rid not in current and not rid.startswith(ONCE)
            and (not p.revoked or p.changed_at >= now - RETAIN_ENDED)]
    total = len(records) + len(gone) + 1
    seq = 0
    for p in gone:
        seq += 1
        version = await _version(session)
        event = to_event(None, info, version=version, sync_type="snapshot", now=now,
                         snapshot=(snapshot_id, seq, total), revoke_of=p.payload)
        _queue(session, info.id, p.record_id, "snapshot", event, now, snapshot_id)
        if not p.revoked:
            p.revoked, p.state, p.changed_at = True, "revoked", now
        p.version = version
    for rec in records:
        seq += 1
        version = await _version(session)
        event = to_event(rec, info, version=version, sync_type="snapshot", now=now, snapshot=(snapshot_id, seq, total))
        _queue(session, info.id, rec.record_id, "snapshot", event, now, snapshot_id)
        _remember(published, session, info.id, rec, version, event, now)
    version = await _version(session)
    _queue(session, info.id, f"snapshot_marker:{snapshot_id}", "marker",
           marker_event(info, version=version, now=now, snapshot_id=snapshot_id, total=total), now, snapshot_id)
    session.add(SnapshotRun(id=snapshot_id, customer_id=info.id, trigger=trigger, started_at=now, total=total))
    return ReconcileResult(queued=total, revoked=len(gone), snapshot_id=snapshot_id)


# --- which customers may send ---------------------------------------------------------------------------------------


async def sendable_customers(session: AsyncSession) -> list[tuple[Customer, Tenant, CustomerDestination]]:
    rows = await session.execute(
        select(Customer, Tenant, CustomerDestination).join(Tenant, Customer.tenant_id == Tenant.id)
        .join(CustomerDestination, CustomerDestination.customer_id == Customer.id)
        .where(Customer.enabled.is_(True), Tenant.send_enabled.is_(True), Tenant.allow_writes.is_(True))
        .order_by(Customer.name))
    return [tuple(r) for r in rows.all()]


def send_blockers(tenant: Tenant, customer: Customer, has_destination: bool) -> list[str]:
    """Why a customer is not sending, in plain words (empty = sending)."""
    out = []
    if not tenant.allow_writes:
        out.append("platform writes are off for this tenant")
    if not tenant.send_enabled:
        out.append("sending is off for this tenant")
    if not customer.enabled:
        out.append("publishing is off for this customer")
    if not has_destination:
        out.append("no destination provisioned")
    return out


# --- deliver -----------------------------------------------------------------------------------------------------


async def _deliver_customer(engine: AsyncEngine, box: SecretBox, connector: Connector, customer: Customer,
                         dest: CustomerDestination, now: datetime, result: TickResult) -> None:
    while True:
        async with scoped_session(engine, all_customers=True) as s:
            head = (await s.scalars(select(Outbox).where(Outbox.customer_id == customer.id, Outbox.status == "pending")
                                    .order_by(Outbox.id).limit(BATCH))).all()
            batch = [(o.id, o.payload, o.attempts) for o in head]
        if not batch or (head[0].next_attempt_at > now):
            return
        ids = [b[0] for b in batch]
        destination = Destination(connector_customer(customer), reference=dict(dest.reference or {}),
                                  secret=box.decrypt(dest.secret_encrypted))
        try:
            delivered = await asyncio.to_thread(connector.publish, connector_customer(customer), destination,
                                                [b[1] for b in batch])
            if len(delivered) != len(batch):
                raise RuntimeError(f"SIEM acknowledged {len(delivered)} of {len(batch)} events")
        except Exception as exc:  # noqa: BLE001 - recorded on the outbox rows, retried with backoff
            attempts = batch[0][2] + 1
            async with scoped_session(engine, all_customers=True) as s:
                await s.execute(update(Outbox).where(Outbox.id.in_(ids)).values(
                    attempts=Outbox.attempts + 1, next_attempt_at=now + backoff(attempts),
                    last_error=f"{type(exc).__name__}: {str(exc)[:500]}"))
            result.failed_batches += 1
            result.errors.append(f"{customer.name}: {type(exc).__name__}: {str(exc)[:200]}")
            log.warning("delivery to %s failed (attempt %s): %s", customer.name, attempts, type(exc).__name__)
            return
        async with scoped_session(engine, all_customers=True) as s:
            for oid, did in zip(ids, delivered, strict=True):
                await s.execute(update(Outbox).where(Outbox.id == oid).values(
                    status="sent", sent_at=now, event_id=did.value, attempts=Outbox.attempts + 1, last_error=None))
            done = select(Outbox.snapshot_id).where(Outbox.customer_id == customer.id, Outbox.snapshot_id.is_not(None),
                                                    Outbox.status == "pending")
            await s.execute(update(SnapshotRun).where(SnapshotRun.customer_id == customer.id,
                                                      SnapshotRun.delivered_at.is_(None),
                                                      SnapshotRun.id.not_in(done)).values(delivered_at=now))
        result.delivered += len(batch)
        if len(batch) < BATCH:
            return


# --- verify ------------------------------------------------------------------------------------------------------


async def _verify(engine: AsyncEngine, connector: Connector, customer: Customer, now: datetime,
                  result: TickResult) -> None:
    async with scoped_session(engine, all_customers=True) as s:
        runs = (await s.scalars(select(SnapshotRun).where(
            SnapshotRun.customer_id == customer.id, SnapshotRun.delivered_at.is_not(None),
            SnapshotRun.verified_at.is_(None), SnapshotRun.delivered_at <= now - VERIFY_AFTER))).all()
        pending = [(r.id, r.total, r.started_at, r.delivered_at) for r in runs]
    for run_id, total, started, delivered_at in pending:
        status, detail, count = None, None, None
        try:
            count = await asyncio.to_thread(connector.count, connector_customer(customer), run_id,
                                            started - timedelta(minutes=5))
            if count >= total:
                status, detail = "ok", f"{count} of {total} events found"
            elif now - delivered_at >= VERIFY_GIVE_UP:
                status, detail = "missing", f"only {count} of {total} events found"
        except Exception as exc:  # noqa: BLE001 - recorded on the run
            detail = f"{type(exc).__name__}: {str(exc)[:300]}"
            if now - delivered_at >= VERIFY_GIVE_UP:
                status = "error"
        async with scoped_session(engine, all_customers=True) as s:
            values: dict[str, Any] = {"verified_count": count, "verify_detail": detail}
            if status:
                values.update(verify_status=status, verified_at=now)
                result.verified.append(f"{run_id}: {status}")
            await s.execute(update(SnapshotRun).where(SnapshotRun.id == run_id).values(**values))


# --- publishing a customer (the scheduler's publish job) --------------------------------------------------


async def publish_customer(engine: AsyncEngine, box: SecretBox, customer_id: uuid.UUID, *,
                           now: datetime | None = None, connector_factory: ConnectorFactory | None = None,
                           result: TickResult | None = None) -> TickResult:
    """One customer's publishing (the scheduler's publish job, "publish now"): reconcile, deliver what its outbox
    holds, verify a delivered snapshot. Not sendable (gates off, no destination): nothing happens."""
    now = now or datetime.now(UTC)
    result = result or TickResult()
    factory = connector_factory or (lambda tenant: connector_for(tenant, box))
    async with scoped_session(engine, all_customers=True) as s:
        target = next((t for t in await sendable_customers(s) if t[0].id == customer_id), None)
    if target is None:
        return result
    customer, tenant, dest = target
    try:
        async with scoped_session(engine, all_customers=True) as s:
            result.reconciled[customer.name] = await reconcile(s, customer.id, now)
        connector = factory(tenant)
        await _deliver_customer(engine, box, connector, customer, dest, now, result)
        await _verify(engine, connector, customer, now, result)
    except Exception as exc:  # noqa: BLE001 - reported; the scheduler retries the job
        result.errors.append(f"{customer.name}: {type(exc).__name__}: {str(exc)[:200]}")
        log.exception("publishing failed for %s", customer.name)
    async with scoped_session(engine, all_customers=True) as s:
        await s.execute(delete(Outbox).where(Outbox.customer_id == customer.id, Outbox.status == "sent",
                                             Outbox.sent_at < now - OUTBOX_RETENTION))
    return result


async def run_once(engine: AsyncEngine, box: SecretBox, *, now: datetime | None = None,
                   connector_factory: ConnectorFactory | None = None) -> TickResult:
    """Every sendable customer, now ("publish now" for all, tests). The worker does not call this: it runs one
    publish job per customer when that customer is due (masterblaster/scheduler)."""
    now = now or datetime.now(UTC)
    result = TickResult()
    async with scoped_session(engine, all_customers=True) as s:
        targets = await sendable_customers(s)
    for customer, _tenant, _dest in targets:
        await publish_customer(engine, box, customer.id, now=now, connector_factory=connector_factory,
                               result=result)
    return result
