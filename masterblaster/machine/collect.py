"""Telemetry collection: connector.fetch -> canonical records -> NormalizedBatch -> facts -> derived fields.

Per customer and canonical stream, resume from the stored watermark, fold each page and advance the watermark IN THE
SAME TRANSACTION as the facts it produced (a crash re-reads at most one page, never double-counts). Reads only:
collection never writes to the SIEM. Runs for customers with ``collect_enabled`` whose connector offers telemetry.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from masterblaster.connectors import catalog
from masterblaster.connectors.base import CanonicalStream, Capability, Connector, Cursor
from masterblaster.connectors.base import Customer as ConnectorCustomer
from masterblaster.core.audit import Actor
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Customer
from masterblaster.scheduler import checkpoint

from . import alert_links
from .aggregate import aggregate_batch
from .canonical import (
    AccountChangeEvent,
    AuthMethodEvent,
    GroupChangeEvent,
    NormalizedBatch,
    OAuthGrantEvent,
    RiskEvent,
)
from .derive import recompute, recompute_customer
from .models import TelemetryWatermark
from .telemetry import (
    append_oauth_grant_record,
    append_record,
    append_role_record,
    append_signin_record,
    parse_ts,
)

log = logging.getLogger("masterblaster.collect")

STREAMS = (CanonicalStream.PROCESS_START, CanonicalStream.NETWORK_CONNECTION, CanonicalStream.AUTHENTICATION,
           CanonicalStream.SIGN_IN, CanonicalStream.DIRECTORY_CHANGE)
PAGE_SIZE = 1000
ALERT_STREAM = "alert"            # watermark key of the alert pipe (not a canonical telemetry stream)
MAX_PAGES_PER_TICK = 20          # per customer and stream; the rest is picked up next tick


def _weigh(event, rec: dict) -> None:
    """Summary rows (query catalog): one record standing for ``count`` events, first seen at ``first_seen``."""
    if "count" in rec:
        event.count = int(rec["count"])
    if rec.get("first_seen"):
        event.first_seen = parse_ts(rec["first_seen"])


def to_batch(stream: CanonicalStream, records: list[dict]) -> NormalizedBatch:
    """Route canonical records to 1.x's translators (docs/TELEMETRY.md)."""
    batch = NormalizedBatch()
    for rec in records:
        kind = rec.get("type")
        if kind == "risk":                                   # identity-protection detections (sign-in stream)
            batch.risk_events.append(RiskEvent(
                identity_alias=rec["identity_alias"], risk_type=rec["risk_type"], timestamp=parse_ts(rec["timestamp"]),
                level=rec.get("level"), state=rec.get("state"), detail=rec.get("detail"), timing=rec.get("timing"),
                ip_address=rec.get("ip_address"), country=rec.get("country")))
            _weigh(batch.risk_events[-1], rec)
        elif kind == "group_change":                         # directory audit: member added to / removed from a group
            batch.group_change_events.append(GroupChangeEvent(
                identity_alias=rec["identity_alias"], identity_alias_type=rec.get("identity_alias_type", "upn"),
                change=rec["change"], timestamp=parse_ts(rec["timestamp"]), group_id=rec.get("group_id"),
                group_name=rec.get("group_name"), actor=rec.get("actor")))
            _weigh(batch.group_change_events[-1], rec)
        elif kind == "account_change":                       # directory audit: account created / updated / ...
            batch.account_change_events.append(AccountChangeEvent(
                identity_alias=rec["identity_alias"], identity_alias_type=rec.get("identity_alias_type", "upn"),
                change=rec["change"], timestamp=parse_ts(rec["timestamp"]),
                properties=[p for p in str(rec.get("properties") or "").split(",") if p],
                account_enabled=rec.get("account_enabled"), actor=rec.get("actor")))
        elif kind == "app_consent":                          # directory audit: OAuth consent -> the grants table
            admin = rec.get("admin_consent")
            batch.oauth_grant_events.append(OAuthGrantEvent(
                app_id=rec["app_id"], sp_id=rec.get("sp_id") or rec["app_id"],
                scopes=str(rec.get("permissions") or "").split(),
                consent_type=None if admin is None else ("AllPrincipals" if admin else "Principal"),
                granted_by=rec["identity_alias"], timestamp=parse_ts(rec["timestamp"])))
        elif kind == "auth_method":                          # a method used outside a counted sign-in (MFA verify)
            batch.authmethod_events.append(AuthMethodEvent(
                identity_alias=rec["identity_alias"], identity_alias_type=rec.get("identity_alias_type", "upn"),
                method=rec["method"], strength=rec.get("strength") or "adequate", timestamp=parse_ts(rec["timestamp"])))
        elif stream == CanonicalStream.SIGN_IN or kind == "signin":
            before = len(batch.signin_events)
            append_signin_record(batch, rec)
            if len(batch.signin_events) > before:           # 2.0 additions the 1.x translator does not carry
                ev = batch.signin_events[-1]
                ev.device_name = rec.get("device_name")
                ev.display_name = rec.get("display_name")
                _weigh(ev, rec)
        elif kind == "role":
            append_role_record(batch, rec)
        elif kind == "oauth_grant":
            append_oauth_grant_record(batch, rec)
        else:
            lens = (len(batch.process_events), len(batch.netconn_events), len(batch.auth_events))
            append_record(batch, rec)
            for events, before in zip((batch.process_events, batch.netconn_events, batch.auth_events), lens,
                                      strict=True):
                if len(events) > before:
                    _weigh(events[-1], rec)
            if len(batch.process_events) > lens[0]:
                batch.process_events[-1].account = rec.get("account")
    return batch


@dataclass
class CollectResult:
    records: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    modes: dict[str, str] = field(default_factory=dict)    # per stream: native | raw | unavailable (decision tree)
    waiting: list[str] = field(default_factory=list)        # streams not due yet (context interval)
    customer_id: uuid.UUID | None = None
    more: list[str] = field(default_factory=list)           # streams that stopped with work left (time slice)

    @property
    def ran(self) -> bool:
        """Did any stream actually read this tick (so the customer's context may have changed)?"""
        return bool(set(self.modes) - set(self.waiting) - {k for k, v in self.modes.items() if v == "unavailable"})


NATIVE_WINDOW = timedelta(days=1)     # a stream's first window; then it adapts (below)
MIN_WINDOW = timedelta(hours=1)
MAX_WINDOW = timedelta(days=7)
NATIVE_LAG = timedelta(minutes=2)     # read up to now - lag: events still arriving at the SIEM are not skipped
ALIGN = timedelta(minutes=15)         # windows end on this grid: a tenant's customers read the same windows (batched)
NATIVE_WINDOWS_PER_TICK = 10
SMALL_WINDOW_ROWS = 2_000             # a window whose answers stayed this small lets the next one double
QUIET_STEPS = 2                       # adaptive interval: after 1, 2 empty runs a stream waits 2x, 4x its interval
MAX_QUIET_WAIT = timedelta(hours=24)
ADAPTIVE_INTERVAL = os.environ.get("MB_ADAPTIVE_INTERVAL", "on") != "off"
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _aligned(t: datetime) -> datetime:
    return EPOCH + ((t - EPOCH) // ALIGN) * ALIGN


def _state(cursor_value: str | None) -> dict:
    try:
        st = json.loads(cursor_value or "{}")
        return st if isinstance(st, dict) else {}
    except (ValueError, TypeError):
        return {}


def stream_interval(connector, cursor_value: str | None) -> timedelta | None:
    """How long a caught-up stream waits before its next read: the context interval (tenant setting, 6 h), longer
    while the stream keeps finding nothing (adaptive: 2x after one empty run, 4x after two, at most 24 h; the first
    event resets it). None: the connector has no context loop (Elastic, on hold): due on every run."""
    every = getattr(connector, "context_interval", None)
    if not every:
        return None
    quiet = int(_state(cursor_value).get("quiet") or 0) if ADAPTIVE_INTERVAL else 0
    return every if not quiet else max(every, min(every * 2 ** min(quiet, QUIET_STEPS), MAX_QUIET_WAIT))


def _native_start(connector, cursor: Cursor | None, until: datetime) -> datetime:
    """Where native collection starts: its own position, else where the raw path had got to (so switching from raw
    to native neither re-reads nor skips), else the connector's backfill (on the window grid)."""
    if cursor is not None:
        st = _state(cursor.value)
        if st.get("mode") == "native" and st.get("since"):
            return datetime.fromisoformat(st["since"])
        fn = getattr(connector, "cursor_time", None)
        at = fn(cursor) if callable(fn) else None
        if at:
            return at
    return _aligned(until - timedelta(days=float(getattr(connector, "backfill_days", 7) or 7)))


def _next_span(span: timedelta, splits: int, rows: int) -> timedelta:
    """Adaptive windows: halve after a window had to be split (it was too big for the SIEM's limits), double after
    a window whose answers stayed small (a quiet customer backfills in a few large windows)."""
    if splits:
        return max(MIN_WINDOW, span / 2)
    if rows < SMALL_WINDOW_ROWS:
        return min(MAX_WINDOW, span * 2)
    return span


ERROR_RETRY = timedelta(minutes=15)   # a failed stream retries sooner than the context interval


def _due(connector, wm: TelemetryWatermark | None, now: datetime) -> bool:
    """The context loop: is this stream due? Yes on first run, while a backlog remains, ``ERROR_RETRY`` after a
    failure, else once its interval (``stream_interval``: the context interval, longer while it stays empty) has
    passed since its last run. Connectors without a context loop (Elastic, on hold): every run of the job."""
    every = stream_interval(connector, wm.cursor if wm else None)
    if not every or wm is None or wm.last_run is None:
        return True
    if wm.last_error:
        return wm.last_run + min(every, ERROR_RETRY) <= now
    st = _state(wm.cursor)
    if not st.get("caught_up", True):
        return True
    try:  # positions saved before the flag existed: a backlog if the position is well behind its last run
        if st.get("since") and datetime.fromisoformat(st["since"]) < wm.last_run - NATIVE_LAG - timedelta(hours=1):
            return True
    except (ValueError, TypeError):
        pass
    return wm.last_run + every <= now


async def _audit_alerts(session, connector, customer_id: uuid.UUID, stream, batch: NormalizedBatch,
                        now: datetime) -> None:
    """Directory changes may become posture changes (alerts): sources/audit_alerts.py, off unless the SIEM
    connection's ``audit_change_alerts`` says otherwise."""
    if stream != CanonicalStream.DIRECTORY_CHANGE:
        return
    from masterblaster.sources import audit_alerts  # noqa: PLC0415 - sources imports the collector
    mode = audit_alerts.mode_of(connector)
    if mode != "off":
        n = await audit_alerts.emit(session, customer_id, batch, mode, now)
        if n:
            log.info("audit-log alerts: %s posture change(s) recorded", n)


def connector_customer(customer: Customer) -> ConnectorCustomer:
    return ConnectorCustomer(customer.external_id, customer.name, customer.parent_external_id,
                             dict(customer.attributes or {}))


async def collect_customer(engine: AsyncEngine, connector: Connector, customer: Customer, *,
                           until: datetime | None = None, streams=STREAMS, max_pages: int = MAX_PAGES_PER_TICK,
                           alerts: bool = True, job_key: str | None = None,
                           deadline: float | None = None) -> CollectResult:
    """One customer's context loop (``collect_customers`` for one)."""
    res = await collect_customers(engine, connector, [customer], until=until, streams=streams, max_pages=max_pages,
                                  alerts=alerts, job_keys={customer.id: job_key} if job_key else None,
                                  deadline=deadline)
    return res[customer.id]


async def collect_customers(engine: AsyncEngine, connector: Connector, customers: list[Customer], *,
                            until: datetime | None = None, streams=STREAMS, max_pages: int = MAX_PAGES_PER_TICK,
                            alerts: bool = True, job_keys: dict[uuid.UUID, str] | None = None,
                            deadline: float | None = None) -> dict[uuid.UUID, CollectResult]:
    """The context loop of one or several customers of one tenant: their telemetry streams (one pipe per stream,
    concurrently) and their SIEM alerts.

    - **Batched queries.** In a native stream, the customers due at the same position read each window together:
      one SIEM query per spec for all of them (``connector.summarize_many``), split back per customer. Each customer
      keeps its own watermark, facts, checkpoints and errors; windows end on a 15-minute grid so positions line up.
    - **Resume** (``job_keys``, scheduler runs): every window's SIEM answers are checkpointed as they arrive and
      cleared once the window is committed for every customer of it.
    - **Time slice** (``deadline``, ``time.monotonic()``): no new window or page starts after it; the stream reports
      ``more`` and the scheduler re-queues the job.
    - **Adaptive windows**: a window that had to be split halves the next, a small one doubles it (1 h to 7 days).
    - **Adaptive interval**: a stream that keeps finding nothing waits longer (``stream_interval``)."""
    until = until or datetime.now(UTC)
    results = {c.id: CollectResult(customer_id=c.id) for c in customers}
    by_id = {c.id: c for c in customers}
    ext = {c.id: connector_customer(c) for c in customers}
    actor = Actor.system("collector")
    # writes take turns per customer (its streams share hosts and identities: two transactions creating the same
    # one would collide); different customers never share rows
    locks = {c.id: asyncio.Lock() for c in customers}
    batched = len(customers) > 1 and callable(getattr(connector, "summarize_many", None))

    def store(customer_id: uuid.UUID, scope: str):
        key = (job_keys or {}).get(customer_id)
        return checkpoint.CheckpointStore(engine, customer_id, key, scope) if key else None

    def out_of_time() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    async def fail(customer_id: uuid.UUID, key: str, exc: Exception, what: str = "collection") -> None:
        msg = f"{type(exc).__name__}: {str(exc)[:300]}"
        results[customer_id].errors.append(f"{by_id[customer_id].name}/{key}: {msg}")
        log.warning("%s failed for %s/%s: %s", what, by_id[customer_id].name, key, msg)
        async with locks[customer_id], scoped_session(engine, customer_ids=[customer_id]) as s:
            await _save_watermark(s, customer_id, key, None, 0, msg, keep_cursor=True)

    async def fold(customer_id: uuid.UUID, stream, records: list[dict]) -> None:
        async with scoped_session(engine, customer_ids=[customer_id]) as s:
            batch = to_batch(stream, records)
            touched = await aggregate_batch(s, customer_id, batch, actor)
            await recompute(s, touched.hosts, touched.identities)
            await _audit_alerts(s, connector, customer_id, stream, batch, until)

    async def native(stream, key: str, group: list[Customer], since: datetime, states: dict) -> None:
        """One group of customers at the same position: window by window, one set of queries for all."""
        queries = catalog.STREAM_QUERIES[stream]
        end_at = _aligned(until - NATIVE_LAG)
        lead = group[0]
        cp = store(lead.id, f"collect:{key}")
        span = min(timedelta(seconds=float(states[c.id].get("span") or NATIVE_WINDOW.total_seconds()))
                   for c in group)
        totals = {c.id: 0 for c in group}
        with checkpoint.using(cp):
            for i in range(NATIVE_WINDOWS_PER_TICK):
                if since >= end_at:
                    break
                if i and out_of_time():
                    for c in group:
                        results[c.id].more.append(key)
                    break
                end = min(end_at, since + span)
                if cp:            # a resumed window keeps the end it was started with: the same queries, found again
                    plan_key = checkpoint.key_of("window", [c.external_id for c in group], since.isoformat())
                    planned = await cp.aget(plan_key)
                    if planned and datetime.fromisoformat(planned["end"]) <= end_at:
                        end = datetime.fromisoformat(planned["end"])
                    else:
                        await cp.aput(plan_key, {"end": end.isoformat()})
                per: dict[uuid.UUID, dict[str, Any]] = {c.id: {"records": [], "notes": [], "splits": 0}
                                                        for c in group}
                for q in queries:          # counted rows and state rows (count 0) over the same window
                    if len(group) == 1:
                        answers = {lead.external_id: await asyncio.to_thread(
                            connector.summarize, ext[lead.id], q, since, end)}
                    else:
                        answers = await asyncio.to_thread(connector.summarize_many, [ext[c.id] for c in group], q,
                                                          since, end)
                    for c in group:
                        summary = answers.get(c.external_id)
                        if summary is None:
                            continue
                        per[c.id]["records"] += summary.records
                        per[c.id]["splits"] += summary.splits
                        if not summary.complete:
                            per[c.id]["notes"].append(f"{q}: {summary.note or 'incomplete'}")
                rows = max(len(p["records"]) for p in per.values())
                span = _next_span(span, max(p["splits"] for p in per.values()), rows)
                for c in group:
                    p = per[c.id]
                    counted = sum(int(r.get("count", 1)) for r in p["records"])
                    totals[c.id] += counted
                    done = end >= end_at
                    quiet = int(states[c.id].get("quiet") or 0)
                    if counted:
                        quiet = 0
                    elif done and not totals[c.id]:
                        quiet += 1                 # this run found nothing at all: the stream may wait longer
                    states[c.id]["quiet"] = quiet
                    # caught_up: false while a backlog remains (first backfill, long outage): the job re-queues at once
                    state = json.dumps({"mode": "native", "since": end.isoformat(), "caught_up": done,
                                        "span": int(span.total_seconds()), "quiet": quiet})
                    async with locks[c.id]:
                        if p["records"]:
                            await fold(c.id, stream, p["records"])
                        async with scoped_session(engine, customer_ids=[c.id]) as s:
                            await _save_watermark(s, c.id, key, Cursor(state), counted, None,
                                                  note="; ".join(p["notes"])[:500] or None)   # recorded, not an error
                if cp:
                    await cp.clear()                # the window is committed for every customer: nothing to resume
                since = end
            else:
                if since < end_at:
                    for c in group:
                        results[c.id].more.append(key)
        for c in group:
            results[c.id].records[key] = totals[c.id]

    async def raw(stream, key: str, customer: Customer, cursor: Cursor | None) -> None:
        total = 0
        if cursor is not None and cursor.value.startswith('{"mode": "native"'):
            cursor = None          # back to raw (connector changed): its own cursor starts afresh
        for i in range(max_pages):            # the raw cursor holds the job and page: it resumes by itself
            if i and out_of_time():
                results[customer.id].more.append(key)
                break
            page = await asyncio.to_thread(connector.fetch, ext[customer.id], stream, cursor, until, PAGE_SIZE)
            async with locks[customer.id]:
                if page.items:
                    await fold(customer.id, stream, page.items)
                cursor = page.next_cursor or cursor
                async with scoped_session(engine, customer_ids=[customer.id]) as s:
                    await _save_watermark(s, customer.id, key, cursor, len(page.items), None)
            total += len(page.items)
            if page.exhausted or not page.items:
                break
        else:
            results[customer.id].more.append(key)      # page budget spent: more to read
        results[customer.id].records[key] = total

    async def pipe(stream) -> None:
        key = str(stream)
        try:
            mode = catalog.plan(connector, stream)           # the decision tree: native summary, else raw events
        except NotImplementedError:
            mode = "unavailable"
        async with scoped_session(engine, customer_ids=list(by_id)) as s:
            wms = {w.customer_id: w for w in (await s.scalars(select(TelemetryWatermark).where(
                TelemetryWatermark.customer_id.in_(list(by_id)), TelemetryWatermark.stream == key))).all()}
        groups: dict[datetime, list[Customer]] = defaultdict(list)
        states: dict[uuid.UUID, dict] = {}
        for c in customers:
            results[c.id].modes[key] = mode
            wm = wms.get(c.id)
            cursor = Cursor(wm.cursor) if wm and wm.cursor else None
            if mode == "unavailable":
                continue
            if mode == "native":
                if not _due(connector, wm, until):
                    results[c.id].waiting.append(key)   # collected less than its interval ago
                    continue
                states[c.id] = _state(cursor.value if cursor else None)
                groups[_native_start(connector, cursor, until) if batched else c.id].append(c)
                continue
            try:
                await raw(stream, key, c, cursor)
            except NotImplementedError:                 # neither native nor raw: say so, never silently empty
                results[c.id].modes[key] = "unavailable"
            except Exception as exc:  # noqa: BLE001 - recorded on the watermark; other customers / streams go on
                await fail(c.id, key, exc)
        for gkey, group in groups.items():
            try:
                since = gkey if batched else _native_start(
                    connector, Cursor(wms[group[0].id].cursor) if group[0].id in wms and wms[group[0].id].cursor
                    else None, until)
                await native(stream, key, group, since, states)
            except Exception as exc:  # noqa: BLE001 - every customer of the window records it
                for c in group:
                    await fail(c.id, key, exc)

    async def alert_pipe(customer: Customer) -> None:
        """The SIEM's alerts, on the same context loop (alert_links.py): one more pipe, its own position."""
        key, result = ALERT_STREAM, results[customer.id]

        @contextlib.asynccontextmanager
        async def writing():
            async with locks[customer.id], scoped_session(engine, customer_ids=[customer.id]) as s:
                yield s
        try:
            async with scoped_session(engine, customer_ids=[customer.id]) as s:
                wm = await s.get(TelemetryWatermark, (customer.id, key))
            result.modes[key] = "native"
            if not _due(connector, wm, until):
                result.waiting.append(key)
                return
            since = _native_start(connector, Cursor(wm.cursor) if wm and wm.cursor else None, until)
            end = until - NATIVE_LAG
            n, pending = 0, 0
            cp = store(customer.id, f"collect:{key}")
            with checkpoint.using(cp):           # alert pages already read come from the checkpoint on a rerun
                if since < end:
                    n, pending = await alert_links.collect(engine, connector, customer.id, ext[customer.id], since,
                                                           end, writing)
                else:
                    pending = await alert_links.resolve_pending(connector, customer.id, ext[customer.id], writing)
            async with writing() as s:           # assets still to look up: stay due (a backlog)
                await _save_watermark(s, customer.id, key, Cursor(json.dumps(
                    {"mode": "native", "since": max(since, end).isoformat(), "caught_up": not pending})), n, None,
                    note=f"{pending} alert asset(s) still to resolve" if pending else None)
            if cp:
                await cp.clear()
            if pending:
                result.more.append(key)
            if n:
                result.records[key] = n
        except Exception as exc:  # noqa: BLE001 - recorded on the watermark; other streams continue
            await fail(customer.id, key, exc, "alert collection")

    await asyncio.gather(*(pipe(stream) for stream in streams))
    if alerts and Capability.ALERTS in connector.capabilities() and hasattr(connector, "alerts_changed"):
        gate = asyncio.Semaphore(4)            # after the telemetry pipes: the hosts / identities alerts name exist

        async def gated(c):
            async with gate:
                await alert_pipe(c)
        await asyncio.gather(*(gated(c) for c in customers))
    order = [*map(str, streams), ALERT_STREAM]
    for c in customers:
        res = results[c.id]
        res.records = {s: res.records[s] for s in order if s in res.records}   # stable order
        if res.records.get(str(CanonicalStream.DIRECTORY_CHANGE)):
            # privileged / PIM flags changed: host importance ("N admin accounts") depends on them (1.x full pass)
            async with scoped_session(engine, customer_ids=[c.id]) as s:
                await recompute_customer(s, c.id)
    return results


async def _save_watermark(session, customer_id: uuid.UUID, stream, cursor: Cursor | None, count: int,
                          error: str | None, *, keep_cursor: bool = False, note: str | None = None) -> None:
    """``error``: the stream failed (retried sooner, ERROR_RETRY); ``note``: it ran, with a caveat (e.g. a window SOL
    could not return completely), recorded only. A failure keeps the previous note."""
    values = {"customer_id": customer_id, "stream": str(stream), "cursor": cursor.value if cursor else None,
              "last_run": datetime.now(UTC), "last_count": count, "last_error": error, "last_note": note}
    stmt = insert(TelemetryWatermark).values(**values)
    updates = {"last_run": stmt.excluded.last_run, "last_count": stmt.excluded.last_count,
               "last_error": stmt.excluded.last_error}
    if not error:
        updates["last_note"] = stmt.excluded.last_note
    if not keep_cursor:
        updates["cursor"] = stmt.excluded.cursor
    await session.execute(stmt.on_conflict_do_update(index_elements=["customer_id", "stream"], set_=updates))


