"""Read side of posture: potential access around an entity, and recent posture changes. Runs in the caller's
row-secured session."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .bloodhound import MEMBERSHIP_KINDS
from .models import CustomerSource, PostureChange, PostureFact


def privileged(kind: str, attrs: dict | None) -> bool:
    """A privileged membership: an AD privileged group, or a Tier Zero Entra group."""
    return kind == "member_of" or (kind == "entra_group_member" and bool((attrs or {}).get("tier0")))

LABELS = {"controls": "controls", "admin_to": "is local admin on", "member_of": "is a member of",
          "owns": "owns", "app_role": "holds Entra role", "azure_control": "controls (Azure)",
          "group_member": "is a member of",
          "entra_role": "holds Entra role", "flag": "is"}


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def change_out(c: PostureChange) -> dict[str, Any]:
    return {"id": str(c.id), "kind": c.kind, "subject": c.subject, "object": c.object,
            "subject_entity_id": str(c.subject_entity_id) if c.subject_entity_id else None,
            "object_entity_id": str(c.object_entity_id) if c.object_entity_id else None,
            "before": c.before, "after": c.after, "detected_at": _iso(c.detected_at), "expected": c.expected,
            "expected_reason": c.expected_reason, "impact": c.impact, "severity_hint": c.severity_hint,
            "guidance": c.guidance, "publish": c.publish}


async def entity_posture(session: AsyncSession, entity_id: uuid.UUID, days: int = 90) -> dict[str, Any]:
    facts = (await session.scalars(select(PostureFact).where(
        PostureFact.present.is_(True), PostureFact.kind != "principal",
        or_(PostureFact.subject_entity_id == entity_id, PostureFact.object_entity_id == entity_id))
        .order_by(PostureFact.kind, PostureFact.subject))).all()
    inbound = [{"kind": f.kind, "who": f.subject, "who_type": f.subject_type,
                "tier0": bool((f.attrs or {}).get("tier0"))}
               for f in facts if f.object_entity_id == entity_id and f.kind in ("controls", "admin_to", "member_of")]
    outbound = [{"kind": f.kind, "relation": LABELS.get(f.kind, f.kind), "what": f.object or f.kind,
                 "tier0": bool((f.attrs or {}).get("tier0"))}
                for f in facts if f.subject_entity_id == entity_id and f.kind not in MEMBERSHIP_KINDS]
    groups = sorted(({"name": f.object, "privileged": privileged(f.kind, f.attrs),
                      "direct": bool((f.attrs or {}).get("direct", True))}
                     for f in facts if f.subject_entity_id == entity_id and f.kind in MEMBERSHIP_KINDS),
                    key=lambda g: (not g["privileged"], g["name"].lower()))
    since = datetime.now(UTC) - timedelta(days=days)
    changes = (await session.scalars(select(PostureChange).where(
        PostureChange.detected_at >= since,
        or_(PostureChange.subject_entity_id == entity_id, PostureChange.object_entity_id == entity_id))
        .order_by(PostureChange.detected_at.desc()).limit(50))).all()
    return {"label": "potential access (directory state from BloodHound)",
            "known": bool(facts or changes), "controlled_by": inbound, "has": outbound, "groups": groups,
            "changes": [change_out(c) for c in changes]}


async def customer_changes(session: AsyncSession, customer_id: uuid.UUID, *, days: int = 30,
                        limit: int = 200) -> list[PostureChange]:
    since = datetime.now(UTC) - timedelta(days=days)
    return list((await session.scalars(select(PostureChange).where(
        PostureChange.customer_id == customer_id, PostureChange.detected_at >= since)
        .order_by(PostureChange.detected_at.desc()).limit(limit))).all())


async def customer_sources(session: AsyncSession, customer_id: uuid.UUID) -> list[CustomerSource]:
    return list((await session.scalars(select(CustomerSource).where(CustomerSource.customer_id == customer_id)
                                       .order_by(CustomerSource.created_at))).all())


async def group_counts(session: AsyncSession, ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, int]]:
    """Directory groups per host / identity (from BloodHound): total and privileged, for entity lists."""
    if not ids:
        return {}
    out: dict[uuid.UUID, dict[str, int]] = {}
    for entity_id, kind, attrs in (await session.execute(select(
            PostureFact.subject_entity_id, PostureFact.kind, PostureFact.attrs).where(
            PostureFact.subject_entity_id.in_(ids), PostureFact.present.is_(True),
            PostureFact.kind.in_(MEMBERSHIP_KINDS)))).all():
        c = out.setdefault(entity_id, {"total": 0, "privileged": 0})
        c["total"] += 1
        c["privileged"] += privileged(kind, attrs)
    return out


async def unexplained_counts(session: AsyncSession, ids: list[uuid.UUID], days: int = 30) -> dict[uuid.UUID, int]:
    """Directory changes nobody explained in the last ``days``, per host / identity (as subject or object)."""
    if not ids:
        return {}
    since = datetime.now(UTC) - timedelta(days=days)
    out: dict[uuid.UUID, int] = {}
    wanted = set(ids)
    for subject, obj in (await session.execute(select(PostureChange.subject_entity_id, PostureChange.object_entity_id)
                                               .where(PostureChange.detected_at >= since,
                                                      PostureChange.expected.is_(False),
                                                      or_(PostureChange.subject_entity_id.in_(ids),
                                                          PostureChange.object_entity_id.in_(ids))))).all():
        for eid in {subject, obj} & wanted:
            out[eid] = out.get(eid, 0) + 1
    return out


async def customer_groups(session: AsyncSession, customer_id: uuid.UUID) -> list[dict[str, Any]]:
    """Every directory group of a customer (from BloodHound): members, how many MasterBlaster knows, privileged."""
    groups: dict[str, dict[str, Any]] = {}
    for kind, obj, entity_id, attrs in (await session.execute(select(
            PostureFact.kind, PostureFact.object, PostureFact.subject_entity_id, PostureFact.attrs).where(
            PostureFact.customer_id == customer_id, PostureFact.present.is_(True),
            PostureFact.kind.in_(MEMBERSHIP_KINDS)))).all():
        g = groups.setdefault(obj, {"name": obj, "privileged": privileged(kind, attrs), "members": 0, "known": 0,
                                    "directory": "Entra ID" if kind == "entra_group_member" else "Active Directory"})
        g["members"] += 1
        g["known"] += entity_id is not None
    return sorted(groups.values(), key=lambda g: (not g["privileged"], g["name"].lower()))


async def group_members(session: AsyncSession, customer_id: uuid.UUID, group: str) -> list[dict[str, Any]]:
    rows = (await session.scalars(select(PostureFact).where(
        PostureFact.customer_id == customer_id, PostureFact.present.is_(True), PostureFact.object == group,
        PostureFact.kind.in_(MEMBERSHIP_KINDS)).order_by(PostureFact.subject))).all()
    return [{"name": r.subject, "type": r.subject_type, "entity_id": str(r.subject_entity_id) if r.subject_entity_id
             else None, "direct": bool((r.attrs or {}).get("direct", True)), "since": _iso(r.first_seen)}
            for r in rows]
