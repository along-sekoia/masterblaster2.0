"""Directory audit-log changes as posture changes (alerts), next to BloodHound's snapshot diffs.

The directory-change stream (Entra / Office 365 audit logs, docs/TELEMETRY.md) is collected either way; this turns
selected changes into posture changes, judged against business context exactly like BloodHound's and published once,
so the SIEM's starter rules alert on them. Controlled by the tenant's ``audit_change_alerts`` setting:

  off         (default) nothing: the changes are stored and shown, never alerted
  privileged  privileged group memberships, admin consents, and disabled accounts / password resets of identities
              that matter (privileged, break-glass, executive, IT admin, critical / tier0)
  all         also ordinary group memberships and every disabled account / password reset

Guardrails: only changes from the last ``FRESH`` (a backfill is history, not news); more than ten changes of one kind
for one subject become one grouped change; a membership change already reported (by BloodHound or the audit log) in
the last seven days is not reported again, and BloodHound skips publishing what the audit log already reported.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.entities import resolve
from masterblaster.correlate.judge import BusinessView
from masterblaster.machine.models import IdentityFact

from .bloodhound import MEMBERSHIP_KINDS
from .models import PostureChange, PostureFact
from .posture import DEDUPE_WINDOW, Draft, _base, _group, _record, already_reported

MODES = ("off", "privileged", "all")
FRESH = timedelta(hours=24)
IMPORTANT_TYPES = ("break_glass", "executive_vip", "it_admin")


def mode_of(connector) -> str:
    value = str(getattr(connector, "audit_change_alerts", "off") or "off").lower()
    return value if value in MODES else "off"


async def _identity(session: AsyncSession, customer_id: uuid.UUID, value: str | None) -> uuid.UUID | None:
    if not value:
        return None
    r = await resolve(session, customer_id, "identity", value)
    return r.entity.id if r.known else None


async def _privileged_group(session: AsyncSession, customer_id: uuid.UUID, name: str | None) -> bool:
    """A group BloodHound marks Tier Zero / privileged (any membership fact of it carries ``tier0``)."""
    base = _base(name)
    if not base:
        return False
    for obj, attrs in (await session.execute(select(PostureFact.object, PostureFact.attrs).where(
            PostureFact.customer_id == customer_id, PostureFact.kind.in_(MEMBERSHIP_KINDS),
            PostureFact.present.is_(True)))).all():
        if _base(obj) == base and (attrs or {}).get("tier0"):
            return True
    return False


async def _matters(session: AsyncSession, view: BusinessView, identity_id: uuid.UUID | None) -> bool:
    if identity_id is None:
        return False
    if view.identity_type(identity_id) in IMPORTANT_TYPES or view.criticality(identity_id) in ("tier0", "critical"):
        return True
    fact = await session.get(IdentityFact, identity_id)
    return bool(fact and fact.privileged)


async def emit(session: AsyncSession, customer_id: uuid.UUID, batch, mode: str, now: datetime) -> int:
    """Posture changes for the fresh directory changes of one collected batch. Returns how many were recorded."""
    if mode == "off":
        return 0
    view = await BusinessView.load(session, customer_id, now)
    drafts: list[Draft] = []
    privileged_cache: dict[str, bool] = {}
    for ev in batch.group_change_events:
        if ev.timestamp < now - FRESH:
            continue
        group = ev.group_name or ev.group_id or ""
        if group not in privileged_cache:
            privileged_cache[group] = await _privileged_group(session, customer_id, group)
        privileged = privileged_cache[group]
        if mode == "privileged" and not privileged:
            continue
        kind = f"{'privileged' if privileged else 'group'}_membership_{ev.change}"
        drafts.append(Draft(kind, ev.identity_alias, group, "identity", "group", None,
                            {"actor": ev.actor, "at": ev.timestamp.isoformat()},
                            {"tier0": privileged, "origin": "audit_log"},
                            await _identity(session, customer_id, ev.identity_alias)))
    for ev in batch.account_change_events:
        if ev.timestamp < now - FRESH:
            continue
        if ev.change == "disabled" or (ev.change == "updated" and ev.account_enabled is False):
            kind = "account_disabled"
        elif ev.change == "password_reset":
            kind = "password_reset"
        else:
            continue
        subject_id = await _identity(session, customer_id, ev.identity_alias)
        if mode == "privileged" and not await _matters(session, view, subject_id):
            continue
        drafts.append(Draft(kind, ev.identity_alias, "", "identity", None, None,
                            {"actor": ev.actor, "at": ev.timestamp.isoformat()}, {"origin": "audit_log"}, subject_id))
    for ev in batch.oauth_grant_events:
        if ev.consent_type != "AllPrincipals" or not ev.timestamp or ev.timestamp < now - FRESH:
            continue
        drafts.append(Draft("admin_consent_granted", ev.granted_by or "unknown", ev.app_id, "identity", "application",
                            None, {"scopes": list(ev.scopes), "at": ev.timestamp.isoformat()},
                            {"origin": "audit_log"}, await _identity(session, customer_id, ev.granted_by)))
    if not drafts:
        return 0
    seen = {(c.kind, c.subject, c.object, (c.after or {}).get("at")) for c in (await session.scalars(
        select(PostureChange).where(PostureChange.customer_id == customer_id, PostureChange.origin == "audit_log",
                                    PostureChange.detected_at >= now - DEDUPE_WINDOW))).all()}
    count = 0
    for d in _group(drafts):
        if (d.kind, d.subject, d.object, (d.after or {}).get("at")) in seen:      # this very event: a re-read
            continue
        if await already_reported(session, customer_id, d, now):
            continue
        change = await _record(session, customer_id, None, None, d, now, view, origin="audit_log")
        if d.kind == "account_disabled" or d.kind == "password_reset":
            change.severity_hint = "high" if await _matters(session, view, d.subject_id) else "low"
        elif d.kind == "admin_consent_granted":
            change.severity_hint = "medium" if not change.expected else "info"
        count += 1
    return count
