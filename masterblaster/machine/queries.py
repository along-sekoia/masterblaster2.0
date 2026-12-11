"""Read side of the fact store (MasterBlaster 1.x SPEC SS6/SS8): host and identity context, blast radius.

Flat lookups over precomputed facts, run inside the caller's row-secured session. Every answer echoes its window and
labels itself "observed access" so that entitled / potential access is visibly out of customer here, not silently
missing (that is BloodHound's job, Phase 5c).
"""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.models import Alias, Host, Identity

from . import alert_links
from .canonical import decode_logon_types
from .derive import ROLE_LABELS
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
    IdentityFact,
    IdentityGroupChange,
    IdentityPlatformSeen,
    IdentityRisk,
    IdentityUaSeen,
    OAuthGrant,
)
from .normalize import is_scripting_or_legacy_ua

DEFAULT_WINDOW = 30


async def _judge(session: AsyncSession, customer_id: uuid.UUID):
    """Business Context judgement for this customer's edges (imported here: correlate builds on machine)."""
    from masterblaster.correlate.edges import EdgeJudge
    from masterblaster.correlate.judge import BusinessView
    return await EdgeJudge.load(session, await BusinessView.load(session, customer_id, datetime.now(UTC)))
BLAST_WINDOW = 90


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _since(window_days: int) -> datetime:
    return datetime.now(UTC) - timedelta(days=max(1, min(window_days, 3650)))


def _pct(rows: list[tuple[str, int]]) -> list[dict[str, Any]]:
    total = sum(n for _, n in rows) or 1
    return [{"value": v, "count": n, "pct": round(100 * n / total)} for v, n in sorted(rows, key=lambda r: -r[1])]


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


async def host_context(session: AsyncSession, host_id: uuid.UUID, window_days: int = DEFAULT_WINDOW) -> dict:
    host = await session.get(Host, host_id)
    fact = await session.get(HostFact, host_id)
    out: dict[str, Any] = {"known": fact is not None, "window": f"{window_days}d", "label":
                           f"observed access, {window_days}d window"}
    if host is None or fact is None:
        return out
    since = _since(window_days)
    accounts = (await session.execute(
        select(HostUserSeen, IdentityFact).outerjoin(IdentityFact, IdentityFact.identity_id == HostUserSeen.identity_id)
        .where(HostUserSeen.host_id == host_id, HostUserSeen.last_seen >= since)
        .order_by(HostUserSeen.last_seen.desc()))).all()
    listeners = (await session.scalars(select(HostListener).where(HostListener.host_id == host_id)
                                       .order_by(HostListener.port))).all()
    judge = await _judge(session, fact.customer_id)
    apps = sorted({_basename(p) for p in (await session.scalars(
        select(HostProcessSeen.normalized_path).where(HostProcessSeen.host_id == host_id,
                                                      HostProcessSeen.last_seen >= since))).all()}, key=str.lower)
    out.update({
        "host": host.display_name, "os": fact.os, "derived_role": fact.derived_role,
        "role_label": ROLE_LABELS.get(fact.derived_role or "unknown", fact.derived_role), "exposure": fact.exposure,
        "importance": {"components": fact.importance_components}, "summary": fact.summary,
        "observed_applications": apps,
        "listeners": [{"bind": li.bind_addr, "port": li.port, "process": li.process,
                       "external_peer_seen": li.external_peer_seen, "first_seen": _iso(li.first_seen),
                       "last_seen": _iso(li.last_seen)} for li in listeners],
        "accounts": [{"account": u.account, "identity_id": str(u.identity_id),
                      "logon_types": decode_logon_types(u.logon_types),
                      "privileged": bool(f and f.privileged), "first_seen": _iso(u.first_seen),
                      "last_seen": _iso(u.last_seen), "count": u.event_count,
                      **judge.edge(host_id, u.identity_id, u.account, u.logon_types).as_dict()}
                     for u, f in accounts],
        "updated": _iso(fact.last_updated)})
    out["alerts"] = (await alert_links.entity_alerts(session, fact.customer_id, entity_ids=[host_id])).get(
        host_id, [])[:50]
    return out


async def identity_context(session: AsyncSession, identity_id: uuid.UUID, window_days: int = DEFAULT_WINDOW) -> dict:
    ident = await session.get(Identity, identity_id)
    fact = await session.get(IdentityFact, identity_id)
    out: dict[str, Any] = {"known": fact is not None, "window": f"{window_days}d", "label":
                           f"observed access, {window_days}d window"}
    if ident is None or fact is None:
        return out
    since = _since(window_days)

    async def seen(model, *cols):
        q = select(*[getattr(model, c) for c in cols], model.count).where(
            model.identity_id == identity_id, model.last_seen >= since)
        return (await session.execute(q)).all()

    platforms = await seen(IdentityPlatformSeen, "platform")
    asns = (await session.scalars(select(IdentityAsnSeen).where(IdentityAsnSeen.identity_id == identity_id,
                                                                IdentityAsnSeen.last_seen >= since))).all()
    uas = await seen(IdentityUaSeen, "ua_family", "ua_major")
    apps = (await session.scalars(select(IdentityAppSeen).where(IdentityAppSeen.identity_id == identity_id,
                                                                IdentityAppSeen.last_seen >= since)
                                  .order_by(IdentityAppSeen.count.desc()).limit(20))).all()
    methods = (await session.scalars(select(IdentityAuthMethod).where(IdentityAuthMethod.identity_id == identity_id)
                                     .order_by(IdentityAuthMethod.first_seen))).all()
    hosts = (await session.execute(
        select(HostUserSeen, Host, HostFact).join(Host, Host.id == HostUserSeen.host_id)
        .outerjoin(HostFact, HostFact.host_id == Host.id)
        .where(HostUserSeen.identity_id == identity_id, HostUserSeen.last_seen >= since)
        .order_by(HostUserSeen.last_seen.desc()))).all()
    risks = (await session.scalars(select(IdentityRisk).where(IdentityRisk.identity_id == identity_id,
                                                              IdentityRisk.last_seen >= since)
                                   .order_by(IdentityRisk.last_seen.desc()))).all()
    groups = (await session.scalars(select(IdentityGroupChange).where(
        IdentityGroupChange.identity_id == identity_id, IdentityGroupChange.last_seen >= since)
        .order_by(IdentityGroupChange.last_seen.desc()).limit(50))).all()
    account = (await session.scalars(select(IdentityAccountChange).where(
        IdentityAccountChange.identity_id == identity_id, IdentityAccountChange.last_seen >= since)
        .order_by(IdentityAccountChange.last_seen.desc()))).all()
    newest_state = next((a.account_enabled for a in account if a.account_enabled is not None), None)
    names = [a.lower() for a in (await session.scalars(select(Alias.value_raw).where(
        Alias.entity_type == "identity", Alias.entity_id == identity_id))).all()]
    consents = (await session.scalars(select(OAuthGrant).where(func.lower(OAuthGrant.granted_by).in_(names))
                                      .order_by(OAuthGrant.last_seen.desc()).limit(50))).all() if names else []
    judge = await _judge(session, fact.customer_id)
    countries = Counter()
    for a in asns:
        countries[a.country or "unknown"] += a.count
    n = sum(c for _, c in platforms)
    out.update({
        "identity": ident.display_name, "upn": fact.upn, "summary": fact.summary,
        "observed": {"n": n, "platforms": _pct([(p, c) for p, c in platforms]),
                     "countries": _pct(list(countries.items())),
                     "asns": [{"asn": a.asn, "type": a.asn_type, "country": a.country, "count": a.count,
                               "first_seen": _iso(a.first_seen)} for a in asns],
                     "user_agents": [{"family": f, "major": m, "count": c,
                                      "non_browser_or_legacy": is_scripting_or_legacy_ua(f)} for f, m, c in uas],
                     "apps": [{"app_id": a.app_id, "name": a.app_name, "count": a.count} for a in apps]},
        "assigned": {"privileged": fact.privileged, "pim_eligible": fact.pim_eligible,
                     "owns_app_registration": fact.owns_app_reg},
        "mfa": {"registered": [{"method": m.method, "strength": m.strength, "first_seen": _iso(m.first_seen)}
                               for m in methods]},
        "risk": [{"type": k.risk_type, "level": k.level, "state": k.state, "detail": k.detail, "timing": k.timing,
                  "count": k.count, "first_seen": _iso(k.first_seen), "last_seen": _iso(k.last_seen),
                  "last_ip": k.last_ip, "last_country": k.last_country} for k in risks],
        "account_changes": [{"change": a.change, "properties": list(a.properties or []), "by": a.last_actor,
                             "count": a.count, "last_seen": _iso(a.last_seen)} for a in account],
        "account_enabled": newest_state,
        "group_changes": [{"group": g.group_name or g.group_id, "group_id": g.group_id, "last_change": g.last_change,
                           "by": g.last_actor, "added": g.added, "removed": g.removed,
                           "last_seen": _iso(g.last_seen)} for g in groups],
        "consents_granted": [{"app_id": c.app_id, "sp_id": c.sp_id, "scopes": list(c.scopes or []),
                              "consent_type": c.consent_type, "last_seen": _iso(c.last_seen)} for c in consents],
        "hosts": [{"host": h.display_name, "host_id": str(h.id), "role": hf.derived_role if hf else None,
                   "exposure": hf.exposure if hf else None, "logon_types": decode_logon_types(u.logon_types),
                   "first_seen": _iso(u.first_seen), "last_seen": _iso(u.last_seen), "count": u.event_count,
                   **judge.edge(h.id, identity_id, u.account, u.logon_types).as_dict()}
                  for u, h, hf in hosts],
        "updated": _iso(fact.last_updated)})
    out["alerts"] = (await alert_links.entity_alerts(session, fact.customer_id, entity_ids=[identity_id])).get(
        identity_id, [])[:50]
    return out


def _assessment(rows: list[dict], noun: str) -> str:
    """'14 hosts: 2 web servers (public), 1 domain controller, 11 workstations' (SS6: the profile makes the list)."""
    if not rows:
        return f"no {noun}s observed"
    kinds = Counter((r.get("role") or "unknown") + (" (public)" if r.get("exposure") == "public" else "")
                    for r in rows)

    def plural(kind: str, n: int) -> str:
        name, _, tail = kind.replace("_", " ").partition(" (")
        return f"{n} {name}{'s' if n != 1 else ''}" + (f" ({tail}" if tail else "")

    parts = ", ".join(plural(k, n) for k, n in kinds.most_common())
    crit = Counter(r["criticality"] for r in rows if r.get("criticality") in ("tier0", "critical", "high"))
    business = ", ".join(f"{crit[c]} {c}" for c in ("tier0", "critical", "high") if crit[c])
    head = f"{len(rows)} {noun}{'s' if len(rows) != 1 else ''}: {parts}"
    return head + (f" - business criticality: {business}" if business else "")


async def blast_from_host(session: AsyncSession, host_id: uuid.UUID, window_days: int = BLAST_WINDOW) -> dict:
    """Compromise of this host exposes the accounts seen on it, and the hosts those accounts reach (one hop each).
    Noise (built-in / machine / service-only / scanner) is listed but not counted; edges are judged."""
    since = _since(window_days)
    host = await session.get(Host, host_id)
    judge = await _judge(session, host.customer_id)
    accounts = (await session.execute(
        select(HostUserSeen, IdentityFact).outerjoin(IdentityFact, IdentityFact.identity_id == HostUserSeen.identity_id)
        .where(HostUserSeen.host_id == host_id, HostUserSeen.last_seen >= since)
        .order_by(HostUserSeen.last_seen.desc()))).all()
    rows = [(u, f, judge.edge(host_id, u.identity_id, u.account, u.logon_types)) for u, f in accounts]
    counted = [u.identity_id for u, _, ev in rows if not ev.excluded]
    reach = (await session.execute(
        select(Host, HostFact, func.count(func.distinct(HostUserSeen.identity_id)))
        .join(HostUserSeen, HostUserSeen.host_id == Host.id).outerjoin(HostFact, HostFact.host_id == Host.id)
        .where(HostUserSeen.identity_id.in_(counted), HostUserSeen.host_id != host_id,
               HostUserSeen.last_seen >= since)
        .group_by(Host.id, HostFact.host_id))).all() if counted else []
    hosts = [{"host": h.display_name, "host_id": str(h.id), "role": f.derived_role if f else None,
              "exposure": f.exposure if f else None, "criticality": judge.view.criticality(h.id),
              "via_accounts": n} for h, f, n in reach]
    unexpected = [u.account for u, _, ev in rows if not ev.excluded and not ev.verdict.expected]
    noise = len(rows) - len(counted)
    return {"window": f"{window_days}d", "label": f"observed access, {window_days}d window",
            "accounts": [{"account": u.account, "identity_id": str(u.identity_id),
                          "privileged": bool(f and f.privileged), "logon_types": decode_logon_types(u.logon_types),
                          "first_seen": _iso(u.first_seen), "last_seen": _iso(u.last_seen), "count": u.event_count,
                          **ev.as_dict()} for u, f, ev in rows],
            "reachable_hosts": hosts, "unexpected_accounts": unexpected,
            "summary": (f"{len(counted)} account(s) seen here"
                        + (f" ({noise} more excluded as noise)" if noise else "")
                        + (f", {len(unexpected)} not covered by business context" if unexpected else "")
                        + f" reach {_assessment(hosts, 'other host')}")}


async def blast_from_identity(session: AsyncSession, identity_id: uuid.UUID, window_days: int = BLAST_WINDOW) -> dict:
    since = _since(window_days)
    ident = await session.get(Identity, identity_id)
    judge = await _judge(session, ident.customer_id)
    rows = (await session.execute(
        select(HostUserSeen, Host, HostFact).join(Host, Host.id == HostUserSeen.host_id)
        .outerjoin(HostFact, HostFact.host_id == Host.id)
        .where(HostUserSeen.identity_id == identity_id, HostUserSeen.last_seen >= since)
        .order_by(HostUserSeen.last_seen.desc()))).all()
    sources = (await session.execute(
        select(HostAuthEdge, Host).join(Host, Host.id == HostAuthEdge.source_host_id)
        .where(HostAuthEdge.identity_id == identity_id, HostAuthEdge.last_seen >= since))).all()
    hosts = []
    for u, h, f in rows:
        ev = judge.edge(h.id, identity_id, u.account, u.logon_types)
        hosts.append({"host": h.display_name, "host_id": str(h.id), "role": f.derived_role if f else None,
                      "exposure": f.exposure if f else None, "criticality": judge.view.criticality(h.id),
                      "logon_types": decode_logon_types(u.logon_types), "first_seen": _iso(u.first_seen),
                      "last_seen": _iso(u.last_seen), "count": u.event_count, **ev.as_dict()})
    counted = [h for h in hosts if not h["excluded"]]
    unexpected = [h["host"] for h in counted if not h["expected"]]
    return {"window": f"{window_days}d", "label": f"observed access, {window_days}d window", "hosts": hosts,
            "authenticated_from": sorted({h.display_name for _, h in sources}), "unexpected_hosts": unexpected,
            "summary": _assessment(counted, "host")
            + (f"; {len(unexpected)} not covered by business context" if unexpected else "")}


async def list_overview(session: AsyncSession, entity_type: str, ids: list[uuid.UUID],
                        customer_id: uuid.UUID | None = None) -> dict[uuid.UUID, dict]:
    """One line of machine-derived facts per row of an entity list (hosts / identities / applications)."""
    if not ids:
        return {}
    out: dict[uuid.UUID, dict] = {}
    if entity_type == "application":
        if customer_id is None:
            return {}
        names = {}
        for eid, name in (await session.execute(select(Alias.entity_id, Alias.value_norm).where(
                Alias.entity_id.in_(ids), Alias.alias_type == "process_name"))).all():
            names.setdefault(name, eid)
        exe = func.lower(func.regexp_replace(HostProcessSeen.normalized_path, r"^.*[\\/]", ""))
        for name, hosts, last in (await session.execute(
                select(exe, func.count(func.distinct(HostProcessSeen.host_id)), func.max(HostProcessSeen.last_seen))
                .where(HostProcessSeen.customer_id == customer_id, exe.in_(list(names))).group_by(exe))).all():
            out[names[name]] = {"hosts": hosts, "seen": last}
        return out
    if entity_type not in ("host", "identity"):
        return {}
    if entity_type == "host":
        for f in (await session.scalars(select(HostFact).where(HostFact.host_id.in_(ids)))).all():
            role = f.derived_role if f.derived_role not in (None, "", "unknown") else None
            out[f.host_id] = {"role": role.replace("_", " ") if role else None, "os": f.os,
                              "users": f.user_count, "apps": f.observed_app_count, "seen": f.last_updated,
                              "derived_role": role, "exposure": f.exposure,
                              "important": bool(f.importance_components)}
    else:
        last_signin = dict((await session.execute(        # from the counted sign-in facts (newest seen)
            select(IdentityPlatformSeen.identity_id, func.max(IdentityPlatformSeen.last_seen))
            .where(IdentityPlatformSeen.identity_id.in_(ids)).group_by(IdentityPlatformSeen.identity_id))).all())
        for f in (await session.scalars(select(IdentityFact).where(IdentityFact.identity_id.in_(ids)))).all():
            out[f.identity_id] = {"privileged": f.privileged, "last_signin": last_signin.get(f.identity_id)}
    return out
