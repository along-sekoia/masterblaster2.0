"""Posture: snapshot -> diff -> judged changes (docs/POSTURE_CHANGES.md).

``apply_snapshot`` folds one pull of a source into ``posture_fact`` (current state) and records every difference as a
``posture_change``, judged against Business Context (expected-access rules, time-bound context, labels).
Guardrails: the first snapshot of a source is a silent BASELINE; a snapshot whose fact counts drop sharply is marked
INCOMPLETE and its removals are held back until a complete snapshot confirms them; many changes of one kind for one
subject in one snapshot become a single grouped change. A fact kind a source starts reporting later (e.g.
``group_member``, added after the source's baseline) gets its own silent baseline on that first snapshot.
"""
from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.entities import resolve
from masterblaster.correlate.judge import BusinessView

from .bloodhound import Fact
from .models import PostureChange, PostureFact, PostureSnapshot

INCOMPLETE_DROP = 0.5         # a kind with >= MIN_COUNT facts that drops below half is suspicious
MIN_COUNT = 20
GROUP_THRESHOLD = 10          # more changes than this for one subject + kind -> one grouped change
NEW_OBJECT_DAYS = 30          # "object_created": the directory says it was created this recently
FLAG_KINDS = {"kerberoastable": "kerberoastable_enabled", "asrep_roastable": "asrep_roastable_enabled",
              "unconstrained_delegation": "unconstrained_delegation_enabled"}
SEVERITY_RANK = {s: i for i, s in enumerate(("info", "low", "medium", "high", "critical"))}
# fact kinds added after sources existed: the first snapshot that reports one is its silent baseline
LATER_KINDS = {"group_member", "entra_group_member", "owns", "app_role", "azure_control"}
ORDINARY_GROUP_KINDS = {"group_membership_added", "group_membership_removed"}


def change_kinds(fact_kind: str, obj: str, attrs: dict) -> tuple[str | None, str | None]:
    """(kind when the fact appears, kind when it disappears); None = not a reportable change."""
    if fact_kind == "controls":
        return ("tier0_control_added", "tier0_control_removed") if attrs.get("tier0") else (
            "controller_added", "controller_removed")
    if fact_kind == "admin_to":
        return "admin_rights_added", "admin_rights_removed"
    if fact_kind == "member_of":
        return "privileged_membership_added", "privileged_membership_removed"
    if fact_kind == "group_member":
        return "group_membership_added", "group_membership_removed"
    if fact_kind == "entra_group_member":
        return (("privileged_membership_added", "privileged_membership_removed") if attrs.get("tier0") else
                ("group_membership_added", "group_membership_removed"))
    if fact_kind == "owns":
        return "ownership_added", "ownership_removed"
    if fact_kind == "app_role":
        return "app_role_added", "app_role_removed"
    if fact_kind == "azure_control":
        return "azure_control_added", "azure_control_removed"
    if fact_kind == "entra_role":
        return "entra_role_added", "entra_role_removed"
    if fact_kind == "flag":
        return FLAG_KINDS.get(obj), None
    return None, None


def _key(text: str) -> str:
    return (text or "").strip().lower()


@dataclass
class Draft:
    kind: str
    subject: str
    object: str
    subject_type: str | None
    object_type: str | None
    before: dict | None
    after: dict | None
    attrs: dict
    subject_id: uuid.UUID | None = None
    object_id: uuid.UUID | None = None


@dataclass
class SnapshotResult:
    snapshot_id: uuid.UUID
    baseline: bool
    complete: bool
    changes: list[PostureChange]
    held_removals: int


async def _entity(session, customer_id, etype: str | None, name: str, attrs: dict | None = None) -> uuid.UUID | None:
    """The MasterBlaster host / identity a directory name refers to. BloodHound names users SAM@AD.DOMAIN, which
    rarely matches what telemetry saw (UPN with the e-mail domain, DOMAIN\\user or a bare username), so the
    account's UPN and DOMAIN\\sam (from its principal fact) are tried too; DOMAIN\\sam also tries the bare sam."""
    if etype not in ("host", "identity") or not name:
        return None
    found = await resolve(session, customer_id, etype, name)
    if not found.known and etype == "identity" and attrs:
        if attrs.get("upn"):
            found = await resolve(session, customer_id, "identity", attrs["upn"])
        if not found.known and attrs.get("sam") and attrs.get("domain"):
            found = await resolve(session, customer_id, "identity",
                                  f"{attrs['domain'].split('.', 1)[0]}\\{attrs['sam']}")
    return found.entity.id if found.known else None


async def apply_snapshot(session: AsyncSession, customer_id: uuid.UUID, source_id: uuid.UUID, facts: set[Fact],
                         now: datetime | None = None, *, membership_alerts: str = "all",
                         covered: set[str] | None = None) -> SnapshotResult:
    """``membership_alerts``: ``all`` sends every group membership change to the SIEM; ``privileged`` sends only
    privileged (administrative) ones; ordinary group changes are then still recorded here, not published.
    ``covered``: objects whose controllers / admin rights this pull read (bounded to what MasterBlaster knows).
    An object read for the first time brings its existing relationships along: they are its baseline, not changes
    (otherwise every host telemetry newly discovers would "gain" all its controllers at once)."""
    now = now or datetime.now(UTC)
    rows = {(r.kind, r.subject_key, r.object_key): r for r in (await session.scalars(
        select(PostureFact).where(PostureFact.source_id == source_id))).all()}
    previous = await session.scalar(select(PostureSnapshot).where(
        PostureSnapshot.source_id == source_id, PostureSnapshot.complete.is_(True))
        .order_by(PostureSnapshot.taken_at.desc()).limit(1))
    counts: dict[str, int] = defaultdict(int)
    for f in facts:
        counts[f.kind] += 1
    baseline = not rows
    known_kinds = {r[0] for r in rows}
    silent_kinds = {k for k in LATER_KINDS if k not in known_kinds}   # new kind for this source: baseline it
    drops = [k for k, n in (previous.counts if previous else {}).items()
             if isinstance(n, int) and n >= MIN_COUNT and counts.get(k, 0) < n * INCOMPLETE_DROP]
    complete = not drops
    before = (previous.counts or {}).get("_covered") if previous else None
    newly_covered = set(covered or ()) - set(before) if before is not None else set()
    stored = {**counts, **({"_covered": sorted(covered)} if covered is not None else {})}
    snap = PostureSnapshot(customer_id=customer_id, source_id=source_id, taken_at=now, counts=stored,
                           complete=complete, baseline=baseline,
                           note=None if complete else f"counts dropped sharply for {', '.join(sorted(drops))}: "
                                                      "removals held until a complete snapshot confirms them")
    session.add(snap)
    await session.flush()

    drafts: list[Draft] = []
    current = set()
    who = {_key(f.subject): f.attr_dict for f in facts if f.kind == "principal"}     # sam / domain / upn per name
    for f in facts:
        k = (f.kind, _key(f.subject), _key(f.object))
        current.add(k)
        attrs = f.attr_dict
        row = rows.get(k)
        if row is None or not row.present:
            if row is None:
                row = PostureFact(customer_id=customer_id, source_id=source_id, kind=f.kind, subject_key=k[1],
                                  object_key=k[2], subject=f.subject, object=f.object, subject_type=f.subject_type,
                                  object_type=f.object_type, attrs=attrs, first_seen=now, last_seen=now)
                row.subject_entity_id = await _entity(session, customer_id, f.subject_type, f.subject, who.get(k[1]))
                row.object_entity_id = await _entity(session, customer_id, f.object_type, f.object, who.get(k[2]))
                session.add(row)
                rows[k] = row
            row.present, row.last_seen, row.attrs = True, now, attrs
            added, _ = change_kinds(f.kind, k[2], attrs)
            if f.kind == "principal" and attrs.get("created"):
                created = datetime.fromisoformat(attrs["created"])
                if created >= now - timedelta(days=NEW_OBJECT_DAYS):
                    added = "object_created"
            anchor = k[2] if f.kind == "controls" else k[1] if f.kind == "admin_to" else None
            if anchor in newly_covered:
                added = None                                 # first read of this object: baseline, not change
            if added and not baseline and f.kind not in silent_kinds:
                drafts.append(Draft(added, f.subject, f.object, f.subject_type, f.object_type, None, attrs, attrs,
                                    row.subject_entity_id, row.object_entity_id))
        else:
            if row.subject_entity_id is None and f.subject_type in ("host", "identity"):   # known since? link it
                row.subject_entity_id = await _entity(session, customer_id, f.subject_type, f.subject, who.get(k[1]))
            if row.object_entity_id is None and f.object_type in ("host", "identity"):
                row.object_entity_id = await _entity(session, customer_id, f.object_type, f.object, who.get(k[2]))
            old = dict(row.attrs or {})
            if (f.kind == "principal" and attrs.get("privileged") and attrs.get("password_set")
                    and old.get("password_set") and attrs["password_set"] > old["password_set"] and not baseline):
                drafts.append(Draft("password_reset_privileged", f.subject, "", f.subject_type, None,
                                    {"password_set": old["password_set"]}, {"password_set": attrs["password_set"]},
                                    attrs, row.subject_entity_id))
            row.attrs, row.last_seen = attrs, now
    held = 0
    for k, row in rows.items():
        if k in current or not row.present:
            continue
        if not complete:
            held += 1
            continue
        row.present = False
        _, removed = change_kinds(row.kind, row.object_key, row.attrs or {})
        if removed:
            drafts.append(Draft(removed, row.subject, row.object, row.subject_type, row.object_type,
                                dict(row.attrs or {}), None, dict(row.attrs or {}), row.subject_entity_id,
                                row.object_entity_id))
    await session.flush()

    changes = []
    view = await BusinessView.load(session, customer_id, now) if drafts else None
    for d in _group(drafts):
        change = await _record(session, customer_id, source_id, snap, d, now, view)
        change.publish = not (d.kind in ORDINARY_GROUP_KINDS and membership_alerts == "privileged")
        if change.publish and await reported_from_audit_log(session, customer_id, d, now):
            change.publish = False             # already alerted when the SIEM's audit log reported it
            change.guidance += " Already reported from the directory audit log."
        changes.append(change)
    snap.changes = len(changes)
    return SnapshotResult(snap.id, baseline, complete, changes, held)


def _group(drafts: list[Draft]) -> list[Draft]:
    by: dict[tuple, list[Draft]] = defaultdict(list)
    for d in drafts:
        by[(d.kind, _key(d.subject))].append(d)
    out = []
    for (_, _), items in by.items():
        if len(items) <= GROUP_THRESHOLD:
            out.extend(items)
            continue
        first = items[0]
        objects = sorted(i.object for i in items)
        out.append(Draft(first.kind, first.subject, f"{len(items)} objects", first.subject_type, None,
                         None, {"objects": objects[:200], "count": len(items)}, first.attrs, first.subject_id))
    return out


# --- judging: masterblaster/correlate/judge.py (shared with observed access) ---------------------------------------


GUIDANCE = {
    "tier0_control_added": "{s} can now control Tier Zero object {o}. Unless planned, treat as a possible "
                           "domain-compromise path and verify who granted it.",
    "tier0_control_removed": "{s} no longer controls Tier Zero object {o}.",
    "controller_added": "{s} gained control over {o}.", "controller_removed": "{s} no longer controls {o}.",
    "admin_rights_added": "{s} is now local administrator on {o}.",
    "admin_rights_removed": "{s} is no longer local administrator on {o}.",
    "privileged_membership_added": "{s} is now (effectively) a member of privileged group {o}.",
    "privileged_membership_removed": "{s} left privileged group {o}.",
    "group_membership_added": "{s} joined group {o}.", "group_membership_removed": "{s} left group {o}.",
    "ownership_added": "{s} is now an owner of {o}: owners can add credentials and act as it.",
    "ownership_removed": "{s} is no longer an owner of {o}.",
    "app_role_added": "Service principal {s} was assigned the Entra role {o}.",
    "app_role_removed": "Service principal {s} lost the Entra role {o}.",
    "azure_control_added": "{s} gained control (Owner / User Access Administrator) over Azure resource {o}.",
    "azure_control_removed": "{s} no longer controls Azure resource {o}.",
    "entra_role_added": "{s} was assigned the Entra role {o}.", "entra_role_removed": "{s} lost the Entra role {o}.",
    "kerberoastable_enabled": "{s} became Kerberoastable (has an SPN): its password can be cracked offline.",
    "asrep_roastable_enabled": "{s} no longer requires Kerberos pre-authentication (AS-REP roastable).",
    "unconstrained_delegation_enabled": "{s} is now trusted for unconstrained delegation.",
    "password_reset_privileged": "The password of privileged account {s} was changed.",
    "object_created": "New directory object {s}.",
    # from the SIEM's directory audit logs (sources/audit_alerts.py)
    "account_disabled": "The account {s} was disabled.",
    "password_reset": "The password of {s} was reset by someone else (an administrator or a reset flow).",
    "admin_consent_granted": "{s} granted tenant-wide (admin) consent to application {o}.",
}

DEDUPE_WINDOW = timedelta(days=7)     # the same membership change from the audit log and a BloodHound diff alerts once
MEMBERSHIP_FAMILY = {"group_membership_added": "added", "privileged_membership_added": "added",
                     "group_membership_removed": "removed", "privileged_membership_removed": "removed"}


def _base(name: str | None) -> str:
    """'FINANCE-USERS@CORP.EXAMPLE' / 'Finance-Users' -> 'finance-users' (BloodHound suffixes names with a domain)."""
    return (name or "").strip().lower().split("@")[0]


async def already_reported(session, customer_id, d: Draft, now: datetime, *, origin: str | None = None) -> bool:
    """Was the same membership change (same subject, same group, same direction) recorded in the last
    ``DEDUPE_WINDOW`` (from ``origin`` when given)?"""
    family = MEMBERSHIP_FAMILY.get(d.kind)
    if family is None:
        return False
    q = select(PostureChange).where(
        PostureChange.customer_id == customer_id, PostureChange.detected_at >= now - DEDUPE_WINDOW,
        PostureChange.kind.in_([k for k, f in MEMBERSHIP_FAMILY.items() if f == family]))
    if origin:
        q = q.where(PostureChange.origin == origin)
    for c in (await session.scalars(q)).all():
        same_subject = (c.subject_entity_id == d.subject_id) if (c.subject_entity_id and d.subject_id) else (
            _base(c.subject) == _base(d.subject))
        if same_subject and _base(c.object) == _base(d.object):
            return True
    return False


async def reported_from_audit_log(session, customer_id, d: Draft, now: datetime) -> bool:
    return await already_reported(session, customer_id, d, now, origin="audit_log")


def ordinary_group_severity(view: BusinessView, subject_id, kind: str, expected: bool) -> str:
    """An ordinary group says little on its own: ``low`` when someone joins one (``info`` when expected or a
    removal), ``medium`` when the account is one that matters (break-glass, executive, IT admin, critical / tier0)."""
    if expected or kind.endswith("_removed"):
        return "info"
    important = (view.identity_type(subject_id) in ("break_glass", "executive_vip", "it_admin")
                 or view.criticality(subject_id) in ("tier0", "critical"))
    return "medium" if important else "low"


async def _record(session, customer_id, source_id, snap: PostureSnapshot | None, d: Draft, now,
                  view: BusinessView, origin: str = "snapshot") -> PostureChange:
    subject_id, object_id = d.subject_id, d.object_id
    tier0 = bool(d.attrs.get("tier0")) or d.kind.startswith("tier0") or d.kind.startswith("privileged_membership")
    verdict = view.access(subject_id, object_id, object_tier0=tier0, removal=d.kind.endswith("_removed")).as_dict()
    if d.kind in ORDINARY_GROUP_KINDS:
        verdict["severity_hint"] = ordinary_group_severity(view, subject_id, d.kind, verdict["expected"])
    text = GUIDANCE.get(d.kind, "{s}: {o}").format(s=d.subject, o=d.object or "")
    lead = "Expected" if verdict["expected"] else "Not covered by business context"
    change = PostureChange(customer_id=customer_id, source_id=source_id, snapshot_id=snap.id if snap else None,
                           origin=origin, kind=d.kind,
                           subject=d.subject, object=d.object, subject_entity_id=subject_id,
                           object_entity_id=object_id, before=d.before, after=d.after, detected_at=now,
                           guidance=f"{text} {lead} ({verdict['expected_reason']}).", **verdict)
    session.add(change)
    await session.flush()
    return change
