"""What MasterBlaster knows about one SIEM alert: the alert's hosts, accounts and processes resolved to entities,
judged against business context *as it stood when the alert fired* (docs/CORRELATE.md, "Alert view").

This is the same context the AI agent receives through published events, shown on demand: who / what is involved,
how much it matters, which time-bound context or expected-access rule covers it, and an overall lean. The lean is
a reading of context, never a verdict: "supports a benign explanation", "raises severity", "mixed" or "no context".
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.business.models import ContextItem, EntityLabel
from masterblaster.business.services import context_state
from masterblaster.core.entities import resolve
from masterblaster.machine.models import HostFact, IdentityFact
from masterblaster.sources.bloodhound import MEMBERSHIP_KINDS
from masterblaster.sources.models import PostureChange, PostureFact
from masterblaster.sources.queries import privileged

from .judge import BusinessView

HIGH = ("tier0", "critical")
GOOD_KINDS = ("change_project", "maintenance_window", "travel")


def _label_view(lab: EntityLabel | None) -> dict[str, Any]:
    if lab is None:
        return {}
    keys = ("criticality", "asset_role", "identity_type", "trust", "department", "business_owner",
            "technical_owner", "notes")
    out = {k: getattr(lab, k) for k in keys if getattr(lab, k, None)}
    if lab.sensitivity:
        out["sensitivity"] = list(lab.sensitivity)
    return out


async def _subject(session, customer_id, etype: str, value: str, view: BusinessView) -> dict[str, Any] | None:
    found = await resolve(session, customer_id, etype, value)
    if not found.known and etype == "identity" and "\\" in value:          # DOMAIN\user: try the bare user
        found = await resolve(session, customer_id, etype, value.split("\\", 1)[1])
    out: dict[str, Any] = {"value": value, "type": etype, "known": found.known}
    if not found.known:
        return out
    e = found.entity
    lab = view.labels.get(e.id)
    out.update(id=str(e.id), name=e.display_name, labels=_label_view(lab), criticality=view.criticality(e.id))
    if etype == "host":
        fact = await session.get(HostFact, e.id)
        out["observed"] = {"role": fact.derived_role, "exposure": fact.exposure,
                           "accounts": fact.user_count} if fact else {}
    elif etype == "identity":
        fact = await session.get(IdentityFact, e.id)          # sign-in details (MFA, ...) stay in the SIEM
        out["observed"] = {"privileged": fact.privileged} if fact else {}
    if etype in ("host", "identity"):
        out["groups"] = sorted({o for o, in (await session.execute(select(PostureFact.object).where(
            PostureFact.subject_entity_id == e.id, PostureFact.present.is_(True),
            PostureFact.kind.in_(MEMBERSHIP_KINDS)))).all()})
        out["privileged_groups"] = sorted({o for o, k, a in (await session.execute(select(
            PostureFact.object, PostureFact.kind, PostureFact.attrs).where(
            PostureFact.subject_entity_id == e.id, PostureFact.present.is_(True),
            PostureFact.kind.in_(MEMBERSHIP_KINDS)))).all() if privileged(k, a)})
    return out


async def alert_context(session: AsyncSession, customer_id: uuid.UUID, alert: dict[str, Any]) -> dict[str, Any]:
    """``alert``: a connector's ``alert_subjects`` result (hosts, accounts, processes, created_at, ...)."""
    at = datetime.fromisoformat(alert["created_at"]) if alert.get("created_at") else datetime.now(UTC)
    view = await BusinessView.load(session, customer_id, at)
    hosts = [x for x in [await _subject(session, customer_id, "host", h, view) for h in alert.get("hosts", [])] if x]
    accounts = [x for x in [await _subject(session, customer_id, "identity", a, view)
                            for a in alert.get("accounts", [])] if x]
    seen_ids: set[str] = set()
    accounts = [a for a in accounts if not (a.get("id") and (a["id"] in seen_ids or seen_ids.add(a["id"])))]
    apps = []
    for p in alert.get("processes", []):
        found = await resolve(session, customer_id, "application", p)
        lab = view.labels.get(found.entity.id) if found.known else None
        apps.append({"value": p, "known": found.known, "id": str(found.entity.id) if found.known else None,
                     "name": found.entity.display_name if found.known else p, "labels": _label_view(lab)})

    ids = {s["id"] for s in hosts + accounts + apps if s.get("id")}
    items = (await session.scalars(select(ContextItem).where(ContextItem.customer_id == customer_id))).all()
    context = [{"kind": c.kind, "title": c.title, "body": c.body, "countries": c.countries,
                "valid_from": c.valid_from.isoformat() if c.valid_from else None,
                "valid_until": c.valid_until.isoformat() if c.valid_until else None,
                "entities": [e.get("name") for e in c.entities]}
               for c in items if context_state(c, at) == "active" and ids & {e.get("id") for e in c.entities}]

    access = []
    for a in accounts:
        for h in hosts:
            if a.get("id") and h.get("id"):
                verdict = view.access(uuid.UUID(a["id"]), uuid.UUID(h["id"]))
                access.append({"who": a["name"], "on": h["name"], "expected": verdict.expected,
                               "reason": verdict.reason, "severity_hint": verdict.severity_hint})
    since = at.replace(tzinfo=at.tzinfo or UTC)
    changes = [{"kind": c.kind, "subject": c.subject, "object": c.object, "detected_at": c.detected_at.isoformat(),
                "severity_hint": c.severity_hint, "guidance": c.guidance}
               for c in (await session.scalars(select(PostureChange).where(
                   PostureChange.customer_id == customer_id,
                   (PostureChange.subject_entity_id.in_([uuid.UUID(i) for i in ids]))
                   | (PostureChange.object_entity_id.in_([uuid.UUID(i) for i in ids])))
                   .order_by(PostureChange.detected_at.desc()).limit(20))).all()
               if abs((c.detected_at - since).days) <= 30]

    good, bad = [], []
    for c in context:
        text = f"{c['kind'].replace('_', ' ')}: {c['title']}"
        if c["kind"] in GOOD_KINDS:
            good.append(text)
        elif c["kind"] == "open_case":
            bad.append(text)
        elif c["kind"] == "general_note":                  # a note warns or reassures; read its wording
            warns = any(w in (c["body"] or "").lower() for w in ("hostile", "never", "unexpected", "escalate"))
            (bad if warns else good).append(text)
    for x in access:
        (good if x["expected"] else bad).append(
            f"{x['who']} on {x['on']}: {'expected (' + x['reason'] + ')' if x['expected'] else 'no rule expects this'}")
    for s in hosts + accounts:
        if s.get("criticality") in HIGH:
            bad.append(f"{s['name']} is {s['criticality']}")
        itype = (s.get("labels") or {}).get("identity_type")
        if itype in ("executive_vip", "break_glass"):
            bad.append(f"{s['name']} is {itype.replace('_', ' ')}")
        if s.get("privileged_groups"):
            bad.append(f"{s['name']} is in {', '.join(g.split('@')[0] for g in s['privileged_groups'][:3])}")
    for a in apps:
        trust = (a.get("labels") or {}).get("trust")
        if trust == "prohibited":
            bad.append(f"{a['name']} is a prohibited application")
        elif trust == "approved":
            good.append(f"{a['name']} is an approved application")
    known = any(s.get("known") for s in hosts + accounts + apps)
    if not known and not context:
        lean = "no_context"
    elif good and not bad:
        lean = "benign"
    elif bad and not good:
        lean = "raises_severity"
    elif good and bad:
        lean = "mixed"
    else:
        lean = "no_context"
    return {"alert": {k: alert.get(k) for k in ("id", "short_id", "title", "rule", "urgency", "urgency_label",
                                               "status", "created_at", "first_seen", "events", "command_lines",
                                               "ips")},
            "judged_at": at.isoformat(), "hosts": hosts, "accounts": accounts, "applications": apps,
            "context": context, "access": access, "posture_changes": changes,
            "lean": lean, "supports_benign": good, "raises_severity": bad}


LEAN_TEXT = {"benign": "Business context supports a benign explanation",
             "raises_severity": "Business context raises the severity",
             "mixed": "Business context points both ways",
             "no_context": "No business context for what this alert involves"}
