"""The profiler: folds a NormalizedBatch into durable facts (MasterBlaster 1.x worker/aggregate.py @ 568a6d1).

Same folding rules as 1.x: group in memory per fact key, then one upsert per key where first_seen never moves later
(1.x kept the stored value; 2.0 takes the earlier one, so pages that arrive out of order still converge - identical to
1.x for in-order input), last_seen = GREATEST, counters add, logon-type bits OR together, fidelity never downgrades from
'full'. What changed: hosts and identities are the shared 2.0 entities (resolved or created through the alias table,
once per batch), every row carries its customer, and statements go through SQLAlchemy instead of raw asyncpg.
No raw event is stored.
"""
from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, case, func, literal_column, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.audit import Actor
from masterblaster.core.entities import resolve, upsert
from masterblaster.core.models import Alias, Identity

from .canonical import AuthEvent, NetConnEvent, NormalizedBatch, ProcessEvent, SignInEvent
from .models import (
    HostAuthEdge,
    HostFact,
    HostListener,
    HostProcessSeen,
    HostUserSeen,
    IdentityAccountChange,
    IdentityAppSeen,
    IdentityAsnSeen,
    IdentityAuthMethod,
    IdentityDeviceSeen,
    IdentityFact,
    IdentityGroupChange,
    IdentityPlatformSeen,
    IdentityRisk,
    IdentityUaSeen,
    OAuthGrant,
)
from .normalize import is_ephemeral_port, is_private_address, normalize_path, parse_user_agent, process_fidelity
from .privileged_roles import PRIVILEGED_ROLE_NAMES


def _like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_NOT_PEOPLE = ("system", "local service", "network service", "anonymous logon", "dwm-", "umfd-")


def _person_account(account: str | None) -> bool:
    a = (account or "").strip().lower()
    user = a.rsplit("\\", 1)[-1]
    return bool(user) and not user.endswith("$") and not user.startswith(_NOT_PEOPLE)


async def _host_users(session, customer_id, pairs: dict[tuple, dict]) -> None:
    """HostUserSeen rows for (host, identity) pairs seen outside logon events (2.0: processes run by a user, Entra
    sign-ins from a named device). No logon type is claimed: the bits stay 0 ("how" unknown)."""
    rows = [{"host_id": h, "identity_id": i, "customer_id": customer_id, "account": v["account"],
             "first_seen": v["first_seen"], "last_seen": v["last_seen"], "logon_types": 0,
             "event_count": v["count"]} for (h, i), v in pairs.items()]
    await _upsert(session, HostUserSeen, rows, ["host_id", "identity_id"], {
        "last_seen": _greatest("last_seen"), "event_count": _add("event_count"),
        "logon_types": lambda t, ex: t.logon_types.op("|")(ex.logon_types)})


@dataclass
class Touched:
    hosts: set[uuid.UUID] = field(default_factory=set)
    identities: set[uuid.UUID] = field(default_factory=set)


class Resolver:
    """Host / identity entity for a telemetry identifier, created on first sight; cached for the batch."""

    def __init__(self, session: AsyncSession, customer_id: uuid.UUID, actor: Actor):
        self.session, self.customer_id, self.actor = session, customer_id, actor
        self._hosts: dict[tuple[str, str], uuid.UUID] = {}      # (agent id, hostname) or ("src", value)
        self._identities: dict[str, uuid.UUID] = {}
        self._apps: dict[str, uuid.UUID] = {}

    async def host(self, sensor_id: str | None, hostname: str | None, os: str | None = None) -> uuid.UUID:
        key = ((sensor_id or "").lower(), (hostname or "").lower())
        if key not in self._hosts:
            typed = [("sensor_id", sensor_id)] if sensor_id else None
            if sensor_id and hostname:
                await self._adopt_named_host(sensor_id, hostname)
            res = await upsert(self.session, self.actor, self.customer_id, "host", hostname or "", typed_aliases=typed)
            entity = res.entity
            if hostname and sensor_id and entity.display_name.lower() == sensor_id.lower():
                entity.display_name = hostname       # first seen as a logon source id, now we know its name
            stmt = insert(HostFact).values(host_id=entity.id, customer_id=self.customer_id, os=os)
            await self.session.execute(stmt.on_conflict_do_update(
                index_elements=[HostFact.host_id], set_={"os": func.coalesce(stmt.excluded.os, HostFact.os)}))
            self._hosts[key] = entity.id
        elif os:
            await self.session.execute(update(HostFact).where(HostFact.host_id == self._hosts[key]).values(os=os))
        return self._hosts[key]

    async def application(self, image_path: str) -> uuid.UUID | None:
        """2.0: every process image seen becomes an application entry (by executable name), so it can be
        labelled approved / prohibited. Curated entries with the same process name are reused."""
        exe = re.split(r"[\\/]", (image_path or "").strip())[-1]
        if not exe or exe.lower() in ("unknown", "<unknown>"):
            return None
        key = exe.lower()
        if key not in self._apps:
            self._apps[key] = (await upsert(self.session, self.actor, self.customer_id, "application", exe)).entity.id
        return self._apps[key]

    async def _adopt_named_host(self, sensor_id: str, hostname: str) -> None:
        """2.0: a host first known only by name (an Entra sign-in device, a logon source) that an EDR agent now
        reports: give it the agent id instead of creating a second host with the same name. Only when the name
        points at one host that has no agent id yet."""
        if (await resolve(self.session, self.customer_id, "host", sensor_id)).known:
            return
        named = await resolve(self.session, self.customer_id, "host", hostname)
        if not named.known or await self.session.scalar(select(Alias.id).where(
                Alias.entity_id == named.entity.id, Alias.alias_type == "sensor_id").limit(1)):
            return
        self.session.add(Alias(customer_id=self.customer_id, entity_type="host", entity_id=named.entity.id,
                               alias_type="sensor_id", value_norm=sensor_id.strip().lower(),
                               value_raw=sensor_id.strip()))
        await self.session.flush()

    async def source_host(self, value: str) -> uuid.UUID:
        """A logon's source: an EDR agent id (1.x) or, from Windows logs, a workstation name or IP. Use the host it
        already names (agent id first, then hostname forms); otherwise register it by what it looks like."""
        key = ("src", value.strip().lower())
        if key not in self._hosts:
            found = await resolve(self.session, self.customer_id, "host", value)
            if found.known:
                self._hosts[key] = found.entity.id
            else:
                self._hosts[key] = await self.host(None, value)
        return self._hosts[key]

    async def _bridge(self, alias: str) -> list[str]:
        """2.0: the same person seen as DOMAIN backslash user (Windows) and as user@domain (Entra). When exactly one
        known identity has the other form with the same user part, return it so both forms land on one entity.
        Ambiguous (several matches) or absent: nothing, the identities stay apart."""
        a = alias.strip().lower()
        if "\\" in a:
            user = a.split("\\", 1)[1]
            rows = (await self.session.execute(select(Alias.entity_id, Alias.value_raw).where(
                Alias.customer_id == self.customer_id, Alias.entity_type == "identity", Alias.alias_type == "upn",
                Alias.value_norm.like(f"{_like(user)}@%")))).all()
        elif "@" in a:
            user = a.split("@", 1)[0]
            rows = (await self.session.execute(select(Alias.entity_id, Alias.value_raw).where(
                Alias.customer_id == self.customer_id, Alias.entity_type == "identity",
                Alias.alias_type == "domain_sam", Alias.value_norm.like(f"%\\\\{_like(user)}")))).all()
        else:
            return []
        # already known by this exact (strong) form: nothing to bridge. Not resolve(): it also accepts the bare
        # username, which the upsert then (rightly) refuses to merge on, and a second identity would appear.
        if await self.session.scalar(select(Alias.id).where(
                Alias.customer_id == self.customer_id, Alias.entity_type == "identity",
                Alias.alias_type == ("domain_sam" if "\\" in a else "upn"), Alias.value_norm == a).limit(1)):
            return []
        entities = {e for e, _ in rows}
        return [rows[0][1]] if len(entities) == 1 else []

    async def identity(self, alias: str) -> uuid.UUID:
        key = alias.strip().lower()
        if key not in self._identities:
            res = await upsert(self.session, self.actor, self.customer_id, "identity", alias,
                               extra_values=await self._bridge(alias))
            upn = alias.strip() if "@" in alias else None
            stmt = insert(IdentityFact).values(identity_id=res.entity.id, customer_id=self.customer_id, upn=upn)
            await self.session.execute(stmt.on_conflict_do_update(
                index_elements=[IdentityFact.identity_id],
                set_={"upn": func.coalesce(IdentityFact.upn, stmt.excluded.upn)}))
            self._identities[key] = res.entity.id
        return self._identities[key]


CHUNK = 1000


def _bump(store: dict, key: tuple, ts: datetime, n: int = 1, first: datetime | None = None) -> dict:
    """Fold ``n`` events seen from ``first`` (default: ``ts``) to ``ts``: a raw event is n=1; a summary row of the
    query catalog stands for n identical events (n=0: state only, it adds no count)."""
    first = first or ts
    row = store.setdefault(key, {"first_seen": first, "last_seen": ts, "count": 0})
    row["first_seen"] = min(row["first_seen"], first)
    row["last_seen"] = max(row["last_seen"], ts)
    row["count"] += n
    return row


def _w(ev) -> tuple[datetime, int, datetime]:
    """(last seen, count, first seen) of a canonical event or summary row."""
    return ev.timestamp, ev.count, ev.first_seen or ev.timestamp


async def _upsert(session: AsyncSession, model, rows: list[dict[str, Any]], keys: Iterable[str],
                  updates: dict[str, Any]) -> None:
    """One INSERT .. ON CONFLICT per row set. ``updates`` maps column -> callable(table, excluded)."""
    table, keys = model.__table__, list(keys)
    if "first_seen" in table.c:     # only ever moves EARLIER: late-arriving older events (unordered SIEM pages)
        updates = {"first_seen": lambda t, ex: func.least(t.first_seen, ex.first_seen), **updates}
    for start in range(0, len(rows), CHUNK):          # stay far below the 32767 bind-parameter limit
        stmt = insert(model).values(rows[start:start + CHUNK])
        await session.execute(stmt.on_conflict_do_update(
            index_elements=keys, set_={col: fn(table.c, stmt.excluded) for col, fn in updates.items()}))


def _greatest(col: str):
    return lambda t, ex: func.greatest(t[col], ex[col])


def _add(col: str):
    return lambda t, ex: t[col] + ex[col]


def _newest(col: str):
    """The value of the newest event: the incoming one only when it is at least as recent (folding order free)."""
    return lambda t, ex: case((and_(ex[col].isnot(None), ex.last_seen >= t.last_seen), ex[col]), else_=t[col])


def _coalesce_new(col: str):
    return lambda t, ex: func.coalesce(ex[col], t[col])


async def aggregate_batch(session: AsyncSession, customer_id: uuid.UUID, batch: NormalizedBatch,
                          actor: Actor | None = None) -> Touched:
    """Fold one batch into the customer's facts. Runs inside the caller's transaction."""
    r = Resolver(session, customer_id, actor or Actor.system("collector"))
    touched = Touched()
    await _processes(session, r, customer_id, batch.process_events, touched)
    await _netconns(session, r, customer_id, batch.netconn_events, touched)
    await _auth(session, r, customer_id, batch.auth_events, touched)
    await _signins(session, r, customer_id, batch.signin_events, touched)
    await _authmethods(session, r, customer_id, batch.authmethod_events, touched)
    await _oauth_grants(session, r, customer_id, batch.oauth_grant_events, touched)
    await _roles(session, r, batch.role_events, touched)
    await _risks(session, r, customer_id, batch.risk_events, touched)
    await _group_changes(session, r, customer_id, batch.group_change_events, touched)
    await _account_changes(session, r, customer_id, batch.account_change_events, touched)
    return touched


def _union_properties(t, ex):
    """Every property name ever seen changed (sorted, distinct): existing row's list + the batch's."""
    return literal_column(
        "(SELECT coalesce(jsonb_agg(DISTINCT v ORDER BY v), '[]'::jsonb) "
        "FROM jsonb_array_elements(identity_account_change.properties || excluded.properties) AS e(v))")


async def _account_changes(session, r: Resolver, customer_id, events, touched: Touched) -> None:
    """2.0: account changes per identity and kind; property names accumulate, the newest event sets the actor and
    (when reported) the enabled state."""
    rows: dict[tuple, dict] = {}
    for ev in events:
        cid = await r.identity(ev.identity_alias)
        touched.identities.add(cid)
        row = rows.setdefault((cid, ev.change), {"first_seen": ev.timestamp, "last_seen": ev.timestamp, "count": 0,
                                                 "props": set(), "last_actor": ev.actor, "account_enabled": None,
                                                 "enabled_at": None})
        row["count"] += 1
        row["props"] |= set(ev.properties)
        row["first_seen"] = min(row["first_seen"], ev.timestamp)
        if ev.timestamp >= row["last_seen"]:
            row.update(last_seen=ev.timestamp, last_actor=ev.actor or row["last_actor"])
        # the enabled state: from the newest event that REPORTS it (events arrive in any order)
        if ev.account_enabled is not None and (row["enabled_at"] is None or ev.timestamp >= row["enabled_at"]):
            row.update(account_enabled=ev.account_enabled, enabled_at=ev.timestamp)
    await _upsert(session, IdentityAccountChange,
                  [{"identity_id": c, "change": k, "customer_id": customer_id, "properties": sorted(v.pop("props")),
                    **{f: x for f, x in v.items() if f != "enabled_at"}} for (c, k), v in rows.items()],
                  ["identity_id", "change"],
                  {"last_seen": _greatest("last_seen"), "count": _add("count"), "properties": _union_properties,
                   **{col: _newest(col) for col in ("last_actor", "account_enabled")}})


async def _group_changes(session, r: Resolver, customer_id, events, touched: Touched) -> None:
    """2.0: membership changes per identity and group; the newest event sets the last change and its actor."""
    rows: dict[tuple, dict] = {}
    for ev in events:
        key = ev.group_id or ev.group_name
        if not key:
            continue
        cid = await r.identity(ev.identity_alias)
        touched.identities.add(cid)
        row = rows.setdefault((cid, key), {"first_seen": ev.first_seen or ev.timestamp, "last_seen": ev.timestamp,
                                           "added": 0,
                                           "removed": 0, "last_change": ev.change, "last_actor": ev.actor,
                                           "group_id": ev.group_id, "group_name": ev.group_name})
        row["added" if ev.change == "added" else "removed"] += ev.count      # a grouped row: many changes
        row["first_seen"] = min(row["first_seen"], ev.first_seen or ev.timestamp)
        if ev.timestamp >= row["last_seen"]:
            row.update(last_seen=ev.timestamp, last_change=ev.change, last_actor=ev.actor,
                       group_name=ev.group_name or row["group_name"], group_id=ev.group_id or row["group_id"])
    await _upsert(session, IdentityGroupChange,
                  [{"identity_id": c, "group_key": k, "customer_id": customer_id, **v} for (c, k), v in rows.items()],
                  ["identity_id", "group_key"],
                  {"last_seen": _greatest("last_seen"), "added": _add("added"), "removed": _add("removed"),
                   **{col: _newest(col) for col in ("last_change", "last_actor", "group_name", "group_id")}})


RISK_LATEST = ("level", "state", "detail", "timing", "last_ip", "last_country")


async def _risks(session, r: Resolver, customer_id, events, touched: Touched) -> None:
    """2.0: identity-protection detections per identity and risk type; the newest detection sets level and state."""
    rows: dict[tuple, dict] = {}
    for ev in events:
        cid = await r.identity(ev.identity_alias)
        touched.identities.add(cid)
        ts, n, first = _w(ev)
        newest = (cid, ev.risk_type) not in rows or ts >= rows[(cid, ev.risk_type)]["last_seen"]
        row = _bump(rows, (cid, ev.risk_type), ts, n, first)
        if newest:
            row.update(level=ev.level, state=ev.state, detail=ev.detail, timing=ev.timing, last_ip=ev.ip_address,
                       last_country=ev.country)
    await _upsert(session, IdentityRisk,
                  [{"identity_id": c, "risk_type": k, "customer_id": customer_id, **v} for (c, k), v in rows.items()],
                  ["identity_id", "risk_type"],
                  {"last_seen": _greatest("last_seen"), "count": _add("count"),
                   **{col: _newest(col) for col in RISK_LATEST}})


async def _processes(session, r: Resolver, customer_id, events: list[ProcessEvent], touched: Touched) -> None:
    grouped: dict[tuple, dict] = {}
    users: dict[tuple, dict] = {}
    for ev in events:
        host_id = await r.host(ev.host_id, ev.hostname, os=ev.os)
        touched.hosts.add(host_id)
        norm_path = normalize_path(ev.image_path)
        await r.application(norm_path)
        norm_parent = normalize_path(ev.parent_path) if ev.parent_path else None
        fidelity, parent_key = process_fidelity(norm_parent)
        ts, n, first = _w(ev)
        row = _bump(grouped, (host_id, norm_path, parent_key), ts, n, first)
        row.setdefault("fidelity", fidelity)
        if _person_account(ev.account):
            ident = await r.identity(ev.account)
            touched.identities.add(ident)
            _bump(users, (host_id, ident), ts, n, first)["account"] = ev.account
    await _host_users(session, customer_id, users)
    rows = [{"host_id": h, "normalized_path": p, "parent_path": pp, "customer_id": customer_id,
             "first_seen": v["first_seen"], "last_seen": v["last_seen"], "exec_count": v["count"],
             "fidelity": v["fidelity"]} for (h, p, pp), v in grouped.items()]
    await _upsert(session, HostProcessSeen, rows, ["host_id", "normalized_path", "parent_path"], {
        "last_seen": _greatest("last_seen"), "exec_count": _add("exec_count"),
        "fidelity": lambda t, ex: case((t.fidelity == "full", "full"), else_=ex.fidelity)})


async def _netconns(session, r: Resolver, customer_id, events: list[NetConnEvent], touched: Touched) -> None:
    grouped: dict[tuple, dict] = {}
    for ev in events:
        if ev.direction != "inbound":
            continue
        if is_ephemeral_port(ev.local_port):       # SS7: exclude ephemeral/dynamic ranges
            continue
        host_id = await r.host(ev.host_id, ev.hostname, os=ev.os)
        touched.hosts.add(host_id)
        process = ev.owning_process or "<unknown>"
        external_peer = not is_private_address(ev.remote_addr)
        ts, n, first = _w(ev)
        row = _bump(grouped, (host_id, ev.local_addr, ev.local_port, process), ts, n, first)
        row["external"] = row.get("external", False) or external_peer
    rows = [{"host_id": h, "bind_addr": b, "port": p, "process": proc, "customer_id": customer_id,
             "external_peer_seen": v["external"], "first_seen": v["first_seen"], "last_seen": v["last_seen"]}
            for (h, b, p, proc), v in grouped.items()]
    await _upsert(session, HostListener, rows, ["host_id", "bind_addr", "port", "process"], {
        "last_seen": _greatest("last_seen"),
        "external_peer_seen": lambda t, ex: t.external_peer_seen | ex.external_peer_seen})


async def _auth(session, r: Resolver, customer_id, events: list[AuthEvent], touched: Touched) -> None:
    pairs: dict[tuple, dict] = {}
    edges: dict[tuple, dict] = {}
    for ev in events:
        if ev.result != "success":
            continue
        dest = await r.host(ev.dest_host_id, ev.dest_hostname)
        touched.hosts.add(dest)
        ident = await r.identity(ev.account)
        touched.identities.add(ident)
        bit = ev.logon_type.bit if ev.logon_type is not None else 0
        ts, n, first = _w(ev)
        row = _bump(pairs, (dest, ident), ts, n, first)
        row["bits"] = row.get("bits", 0) | bit
        row.setdefault("account", ev.account)
        if ev.source_host_id:
            src = await r.source_host(ev.source_host_id)
            touched.hosts.add(src)
            _bump(edges, (dest, ident, src), ts, n, first)
    rows = [{"host_id": h, "identity_id": i, "customer_id": customer_id, "account": v["account"],
             "first_seen": v["first_seen"], "last_seen": v["last_seen"], "logon_types": v["bits"],
             "event_count": v["count"]} for (h, i), v in pairs.items()]
    await _upsert(session, HostUserSeen, rows, ["host_id", "identity_id"], {
        "last_seen": _greatest("last_seen"), "event_count": _add("event_count"),
        "logon_types": lambda t, ex: t.logon_types.op("|")(ex.logon_types), "account": lambda t, ex: ex.account})
    erows = [{"dest_host_id": d, "identity_id": i, "source_host_id": s, "customer_id": customer_id,
              "first_seen": v["first_seen"], "last_seen": v["last_seen"], "count": v["count"]}
             for (d, i, s), v in edges.items()]
    await _upsert(session, HostAuthEdge, erows, ["dest_host_id", "identity_id", "source_host_id"], {
        "last_seen": _greatest("last_seen"), "count": _add("count")})


async def _signins(session, r: Resolver, customer_id, events: list[SignInEvent], touched: Touched) -> None:
    platform, asn, ua, app, device, on_device, names = {}, {}, {}, {}, {}, {}, {}
    for ev in events:
        cid = await r.identity(ev.identity_alias)
        touched.identities.add(cid)
        ts, n, first = _w(ev)
        _bump(platform, (cid, ev.platform), ts, n, first)
        if ev.asn or ev.country:                   # 'unknown' ASN bucket: country known, ASN not (1.x note)
            row = _bump(asn, (cid, ev.asn or "unknown"), ts, n, first)
            if ts >= row["last_seen"]:                 # the newest event's country, whatever the folding order
                row["asn_type"], row["country"] = ev.asn_type, ev.country
        family, major = parse_user_agent(ev.user_agent)
        _bump(ua, (cid, family, major), ts, n, first)["raw_example"] = ev.user_agent
        if ev.app_id:
            _bump(app, (cid, ev.app_id), ts, n, first)["app_name"] = ev.app_name
        if ev.device_id:
            _bump(device, (cid, ev.device_id), ts, n, first)
        if ev.device_name:                         # 2.0: the named device this person signs in from
            host = await r.host(None, ev.device_name)
            touched.hosts.add(host)
            _bump(on_device, (host, cid), ts, n, first)["account"] = ev.identity_alias
        if ev.display_name:
            names[cid] = ev.display_name

    def base(v):
        return {"customer_id": customer_id, "first_seen": v["first_seen"], "last_seen": v["last_seen"],
                "count": v["count"]}

    seen = {"last_seen": _greatest("last_seen"), "count": _add("count")}
    await _upsert(session, IdentityPlatformSeen,
                  [{"identity_id": c, "platform": p, **base(v)} for (c, p), v in platform.items()],
                  ["identity_id", "platform"], seen)
    await _upsert(session, IdentityAsnSeen,
                  [{"identity_id": c, "asn": a, "asn_type": v["asn_type"], "country": v["country"], **base(v)}
                   for (c, a), v in asn.items()],
                  ["identity_id", "asn"], {**seen, "asn_type": _newest("asn_type"),
                                           "country": _newest("country")})
    await _upsert(session, IdentityUaSeen,
                  [{"identity_id": c, "ua_family": f, "ua_major": m, "raw_example": v["raw_example"], **base(v)}
                   for (c, f, m), v in ua.items()],
                  ["identity_id", "ua_family", "ua_major"], {**seen, "raw_example": lambda t, ex: ex.raw_example})
    await _upsert(session, IdentityAppSeen,
                  [{"identity_id": c, "app_id": a, "app_name": v["app_name"], **base(v)} for (c, a), v in app.items()],
                  ["identity_id", "app_id"], {**seen, "app_name": _coalesce_new("app_name")})
    await _upsert(session, IdentityDeviceSeen,
                  [{"identity_id": c, "device_id": d, **base(v)} for (c, d), v in device.items()],
                  ["identity_id", "device_id"], seen)
    await _host_users(session, customer_id, on_device)
    for cid, name in names.items():                # a real name replaces an identifier, never a curated name
        await session.execute(update(Identity).where(
            Identity.id == cid, or_(Identity.display_name.contains("@", autoescape=True),
                                    Identity.display_name.contains("\\", autoescape=True)))   # LIKE escapes "\"
            .values(display_name=name.strip()[:200]))


async def _authmethods(session, r: Resolver, customer_id, events, touched: Touched) -> None:
    rows: dict[tuple, dict] = {}
    for ev in events:
        cid = await r.identity(ev.identity_alias)
        touched.identities.add(cid)
        row = rows.setdefault((cid, ev.method), {"first_seen": ev.timestamp, "last_seen": ev.timestamp,
                                                 "strength": ev.strength})
        row["first_seen"] = min(row["first_seen"], ev.timestamp)
        row["last_seen"] = max(row["last_seen"], ev.timestamp)
    await _upsert(session, IdentityAuthMethod,
                  [{"identity_id": c, "method": m, "customer_id": customer_id, "strength": v["strength"],
                    "first_seen": v["first_seen"], "last_seen": v["last_seen"]} for (c, m), v in rows.items()],
                  ["identity_id", "method"], {"last_seen": _greatest("last_seen")})


async def _oauth_grants(session, r: Resolver, customer_id, events, touched: Touched) -> None:
    rows: dict[tuple, dict] = {}
    grantors: set = set()
    for ev in events:
        ts = ev.timestamp or datetime.now(UTC)
        prev = rows.get((ev.app_id, ev.sp_id))
        newest = prev is None or ts >= prev["last_seen"]       # the newest grant's customers / type / grantor win
        row = {"customer_id": customer_id, "app_id": ev.app_id, "sp_id": ev.sp_id, "scopes": list(ev.scopes),
               "consent_type": ev.consent_type, "granted_by": ev.granted_by} if newest else dict(prev)
        row["first_seen"] = min(ts, prev["first_seen"]) if prev else ts
        row["last_seen"] = max(ts, prev["last_seen"]) if prev else ts
        rows[(ev.app_id, ev.sp_id)] = row
        if ev.granted_by:
            cid = await r.identity(ev.granted_by)
            touched.identities.add(cid)
            grantors.add(cid)
    for cid in grantors:                                         # once per identity, not once per grant event
        await session.execute(update(IdentityFact).where(IdentityFact.identity_id == cid).values(owns_app_reg=True))
    await _upsert(session, OAuthGrant, list(rows.values()), ["customer_id", "app_id", "sp_id"], {
        "last_seen": _greatest("last_seen"), "scopes": _newest("scopes"), "consent_type": _newest("consent_type"),
        "granted_by": _newest("granted_by")})


async def _roles(session, r: Resolver, events, touched: Touched) -> None:
    for ev in events:
        cid = await r.identity(ev.identity_alias)
        touched.identities.add(cid)
        if ev.assignment_type == "eligible":
            await session.execute(update(IdentityFact).where(IdentityFact.identity_id == cid).values(pim_eligible=True))
        elif ev.role_name in PRIVILEGED_ROLE_NAMES:
            await session.execute(update(IdentityFact).where(IdentityFact.identity_id == cid).values(privileged=True))

