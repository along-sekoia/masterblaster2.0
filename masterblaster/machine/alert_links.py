"""SIEM alerts on the context loop, linked to hosts and identities (docs/TELEMETRY.md, "Alerts").

Per context window: the alerts created or updated in it (status changes included) are read in one paged call,
the SIEM assets each names are resolved once to MasterBlaster entities (then cached), and alert -> asset links are
stored. Blast radius and profiles read them back (``entity_alerts``): an entity's own open alerts, and the open
alerts of what it reaches. Reads only; nothing is written to the SIEM.

Connectors hand over canonical records (schema alert.yml: ``alert``, ``alert_asset``; mapping
sources/siem_alerts.yml): nothing here knows a SIEM's field names or status labels.
"""
from __future__ import annotations

import asyncio
import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.entities import resolve
from masterblaster.core.models import Alias, Identity

from .models import SiemAlert, SiemAlertAsset, SiemAlertLink

HIGH_URGENCY = 75                        # canonical urgency 0-100 (schema alert.yml): 75+ counts as high


def is_open(state: str | None) -> bool:
    """Canonical ``state`` (the alert mapping turns the SIEM's statuses into open / closed)."""
    return state != "closed"


def _ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


async def _unique(session: AsyncSession, stmt) -> uuid.UUID | None:
    ids = {r for r in (await session.scalars(stmt.limit(3))).all()}
    return ids.pop() if len(ids) == 1 else None


async def resolve_asset(session: AsyncSession, customer_id: uuid.UUID, info: dict[str, Any]) -> tuple[str | None,
                                                                                                    uuid.UUID | None]:
    """A SIEM asset -> a MasterBlaster host / identity: hosts by host name, else an EDR agent id; accounts by any
    identifier the resolver knows, else a unique email / UPN whose local part is the name, else a unique display
    name. Unknown stays unknown (no entity is created from an alert)."""
    name = (info.get("name") or "").strip()
    kind = (info.get("type") or "").lower()
    if not name:
        return None, None
    if kind == "host":
        for value in [name, *info.get("ids", [])]:
            r = await resolve(session, customer_id, "host", str(value))
            if r.known:
                return "host", r.entity.id
        return None, None
    r = await resolve(session, customer_id, "identity", name)
    if r.known:
        return "identity", r.entity.id
    low = name.lower()
    if "@" not in low and " " not in low:
        eid = await _unique(session, select(Alias.entity_id).where(
            Alias.customer_id == customer_id, Alias.entity_type == "identity", Alias.alias_type.in_(("email", "upn")),
            Alias.value_norm.like(low.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "@%")))
        if eid:
            return "identity", eid
    eid = await _unique(session, select(Identity.id).where(Identity.customer_id == customer_id,
                                                           func.lower(Identity.display_name) == low))
    return ("identity", eid) if eid else (None, None)


LOOKUPS_PER_RUN = 200      # SIEM asset lookups per collection run; a bigger backlog drains on the next ticks
LOOKUP_CONCURRENCY = 8


async def collect(engine, connector, customer_id: uuid.UUID, ext_customer, start: datetime, end: datetime,
                  session_factory) -> tuple[int, int]:
    """Read the window's alerts and store them with their asset links, then resolve assets not looked up yet (at
    most ``LOOKUPS_PER_RUN``, ``LOOKUP_CONCURRENCY`` at a time). Returns (alerts read, assets still pending): while
    assets are pending the caller keeps the alert pipe due, so a first backfill never holds the worker for long."""
    alerts = await asyncio.to_thread(connector.alerts_changed, ext_customer, start, end)
    if alerts:
        async with session_factory() as s:
            await _store(s, customer_id, alerts)
    return len(alerts), await resolve_pending(connector, customer_id, ext_customer, session_factory)


async def resolve_pending(connector, customer_id: uuid.UUID, ext_customer, session_factory) -> int:
    """Look up linked assets that have no row yet (each asset once, ever). Returns how many remain pending."""
    async with session_factory() as s:
        pending = list((await s.scalars(select(SiemAlertLink.asset_id).distinct().where(
            SiemAlertLink.customer_id == customer_id, SiemAlertLink.asset_id.not_in(
                select(SiemAlertAsset.asset_id).where(SiemAlertAsset.customer_id == customer_id))))).all())
        if not pending:
            await _retry_unresolved(s, customer_id)            # entities collected since may match earlier assets
    gate = asyncio.Semaphore(LOOKUP_CONCURRENCY)

    async def lookup(asset_id: str) -> tuple[str, dict]:
        async with gate:
            try:
                return asset_id, await asyncio.to_thread(connector.asset, ext_customer, asset_id)
            except Exception:  # noqa: BLE001 - an unreadable asset stays unresolved; its alert is stored anyway
                return asset_id, {"id": asset_id}
    batch = sorted(pending)[:LOOKUPS_PER_RUN]
    infos = dict(await asyncio.gather(*(lookup(a) for a in batch)))
    now = datetime.now(UTC)
    async with session_factory() as s:
        rows = []
        for asset_id, info in infos.items():
            etype, eid = await resolve_asset(s, customer_id, info)
            rows.append({"customer_id": customer_id, "asset_id": asset_id, "name": info.get("name") or None,
                         "asset_type": info.get("type"), "entity_type": etype, "entity_id": eid, "resolved_at": now})
        for i in range(0, len(rows), CHUNK):
            await s.execute(insert(SiemAlertAsset).values(rows[i:i + CHUNK]).on_conflict_do_nothing())
    return len(pending) - len(batch)


async def _store(s: AsyncSession, customer_id: uuid.UUID, alerts: list[dict[str, Any]]) -> None:
    """Upsert the alerts (status / urgency follow the SIEM) and their asset links: one statement per chunk, not one
    per alert. The newest version of an alert read twice in one window wins."""
    rows: dict[str, dict[str, Any]] = {}
    links: set[tuple[str, str]] = set()
    for a in alerts:
        rows[str(a["id"])] = {"customer_id": customer_id, "alert_id": str(a["id"]), "short_id": a.get("short_id"),
                              "title": (a.get("title") or "")[:500] or None,
                              "rule": (a.get("rule") or "")[:300] or None,
                              "urgency": int(a["urgency"]) if a.get("urgency") is not None else None,
                              "state": "closed" if a.get("state") == "closed" else "open",
                              "status": (a.get("status") or "")[:40] or None, "created_at": _ts(a.get("created_at")),
                              "updated_at": _ts(a.get("updated_at")), "last_seen": _ts(a.get("last_seen"))}
        links.update((str(a["id"]), asset_id) for asset_id in a.get("assets") or [])
    values = list(rows.values())
    for i in range(0, len(values), CHUNK):
        stmt = insert(SiemAlert).values(values[i:i + CHUNK])
        await s.execute(stmt.on_conflict_do_update(
            index_elements=["customer_id", "alert_id"],
            set_={k: stmt.excluded[k] for k in values[0] if k not in ("customer_id", "alert_id")}))
    pairs = [{"customer_id": customer_id, "alert_id": al, "asset_id": asset} for al, asset in sorted(links)]
    for i in range(0, len(pairs), CHUNK):
        await s.execute(insert(SiemAlertLink).values(pairs[i:i + CHUNK]).on_conflict_do_nothing())


CHUNK = 500                # rows per statement (far below the bind-parameter limit)


async def _retry_unresolved(session: AsyncSession, customer_id: uuid.UUID) -> None:
    """Assets unknown when first seen may match an entity collected since: retried locally (no SIEM call)."""
    for row in (await session.scalars(select(SiemAlertAsset).where(
            SiemAlertAsset.customer_id == customer_id, SiemAlertAsset.entity_id.is_(None),
            SiemAlertAsset.name.is_not(None)).limit(500))).all():
        etype, eid = await resolve_asset(session, customer_id, {"name": row.name, "type": row.asset_type})
        if eid:
            row.entity_type, row.entity_id = etype, eid


async def entity_alerts(session: AsyncSession, customer_id: uuid.UUID, *, open_only: bool = False,
                        entity_ids: list[uuid.UUID] | None = None) -> dict[uuid.UUID, list[dict[str, Any]]]:
    """entity id -> its linked alerts (newest first)."""
    q = (select(SiemAlertAsset.entity_id, SiemAlert)
         .join(SiemAlertLink, (SiemAlertLink.customer_id == SiemAlertAsset.customer_id)
               & (SiemAlertLink.asset_id == SiemAlertAsset.asset_id))
         .join(SiemAlert, (SiemAlert.customer_id == SiemAlertLink.customer_id)
               & (SiemAlert.alert_id == SiemAlertLink.alert_id))
         .where(SiemAlertAsset.customer_id == customer_id, SiemAlertAsset.entity_id.is_not(None)))
    if entity_ids is not None:
        q = q.where(SiemAlertAsset.entity_id.in_(entity_ids))
    out: dict[uuid.UUID, dict[str, dict]] = defaultdict(dict)
    for eid, a in (await session.execute(q)).all():
        if open_only and not is_open(a.state):
            continue
        out[eid][a.alert_id] = {"id": a.alert_id, "short_id": a.short_id, "title": a.title, "rule": a.rule,
                                "urgency": a.urgency, "status": a.status, "open": is_open(a.state),
                                "created_at": a.created_at.isoformat() if a.created_at else None}
    return {eid: sorted(v.values(), key=lambda x: x["created_at"] or "", reverse=True) for eid, v in out.items()}


async def stored_subjects(session: AsyncSession, customer_id: uuid.UUID, alert_id: str) -> dict[str, Any] | None:
    """One collected alert in the shape of ``connector.alert_subjects`` (hosts / accounts from its stored assets),
    or None when the alert has not been collected yet (the caller then asks the SIEM)."""
    a = await session.scalar(select(SiemAlert).where(SiemAlert.customer_id == customer_id,
                                                     (SiemAlert.alert_id == alert_id)
                                                     | (SiemAlert.short_id == alert_id)))
    if a is None:
        return None
    assets = (await session.scalars(select(SiemAlertAsset).join(SiemAlertLink, (
        SiemAlertLink.customer_id == SiemAlertAsset.customer_id) & (SiemAlertLink.asset_id == SiemAlertAsset.asset_id))
        .where(SiemAlertLink.customer_id == customer_id, SiemAlertLink.alert_id == a.alert_id))).all()
    if not assets:
        return None
    return {"id": a.alert_id, "short_id": a.short_id, "title": a.title, "rule": a.rule, "urgency": a.urgency,
            "status": a.status, "created_at": a.created_at.isoformat() if a.created_at else None,
            "first_seen": a.created_at.isoformat() if a.created_at else None,
            "hosts": sorted({x.name for x in assets if x.asset_type == "host" and x.name}),
            "accounts": sorted({x.name for x in assets if x.asset_type != "host" and x.name}),
            "processes": [], "command_lines": [], "ips": [], "from": "collected"}
