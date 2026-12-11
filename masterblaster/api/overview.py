"""Read-only summaries for the web UI's overview screens: business context coverage, what to curate next, and the
state of each customer's pipeline. Sessions come from the caller, so row-level security follows the user."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, func, or_, select

from masterblaster.business import services as svc
from masterblaster.business.models import ChangeRequest, EntityLabel
from masterblaster.core.entities import ENTITY_MODELS
from masterblaster.core.models import Host, Identity
from masterblaster.machine.models import HostFact, IdentityFact
from masterblaster.scheduler.models import ScheduledJob
from masterblaster.sources.models import PostureChange

LIST = 8


def _label_join(model, etype: str):
    return and_(EntityLabel.entity_id == model.id, EntityLabel.entity_type == etype)


async def coverage(session, customer_ids: list[uuid.UUID]) -> dict[uuid.UUID, dict]:
    """Per customer: hosts + identities known, and how many carry business labels."""
    out: dict[uuid.UUID, dict] = {cid: {"total": 0, "labelled": 0} for cid in customer_ids}
    if not customer_ids:
        return out
    for etype in ("host", "identity"):
        model = ENTITY_MODELS[etype]
        for cid, total, labelled in (await session.execute(
                select(model.customer_id, func.count(model.id), func.count(EntityLabel.id))
                .outerjoin(EntityLabel, _label_join(model, etype))
                .where(model.customer_id.in_(customer_ids)).group_by(model.customer_id))).all():
            out[cid]["total"] += total
            out[cid]["labelled"] += labelled
    for row in out.values():
        row["pct"] = round(100 * row["labelled"] / row["total"]) if row["total"] else None
    return out


async def customer_overview(session, customer_id: uuid.UUID) -> dict:
    counts = {}
    for etype, model in ENTITY_MODELS.items():
        total, labelled = (await session.execute(
            select(func.count(model.id), func.count(EntityLabel.id))
            .outerjoin(EntityLabel, _label_join(model, etype)).where(model.customer_id == customer_id))).one()
        counts[etype] = {"total": total, "labelled": labelled}
    crit = dict((await session.execute(
        select(EntityLabel.criticality, func.count()).where(EntityLabel.customer_id == customer_id,
                                                           EntityLabel.criticality.is_not(None))
        .group_by(EntityLabel.criticality))).all())
    known = counts["host"]["total"] + counts["identity"]["total"]
    labelled = counts["host"]["labelled"] + counts["identity"]["labelled"]

    host_label = _label_join(Host, "host")
    dcs = (await session.execute(
        select(Host.id, Host.display_name).join(HostFact, HostFact.host_id == Host.id)
        .outerjoin(EntityLabel, host_label)
        .where(Host.customer_id == customer_id, HostFact.derived_role == "domain_controller",
               or_(EntityLabel.criticality.is_(None), EntityLabel.criticality != "tier0"))
        .order_by(Host.display_name).limit(50))).all()
    important = (await session.execute(
        select(Host.id, Host.display_name).join(HostFact, HostFact.host_id == Host.id)
        .outerjoin(EntityLabel, host_label)
        .where(Host.customer_id == customer_id, func.jsonb_array_length(HostFact.importance_components) > 0,
               HostFact.derived_role.is_distinct_from("domain_controller"),
               or_(EntityLabel.criticality.is_(None), EntityLabel.criticality.in_(("standard", "low"))))
        .order_by(Host.display_name).limit(50))).all()
    public = (await session.execute(
        select(Host.id, Host.display_name).join(HostFact, HostFact.host_id == Host.id)
        .outerjoin(EntityLabel, host_label)
        .where(Host.customer_id == customer_id, HostFact.exposure == "public", EntityLabel.id.is_(None))
        .order_by(Host.display_name).limit(50))).all()
    privileged = (await session.execute(
        select(Identity.id, Identity.display_name).join(IdentityFact, IdentityFact.identity_id == Identity.id)
        .outerjoin(EntityLabel, _label_join(Identity, "identity"))
        .where(Identity.customer_id == customer_id, IdentityFact.privileged.is_(True),
               EntityLabel.identity_type.is_(None))
        .order_by(Identity.display_name).limit(50))).all()

    since = datetime.now(UTC) - timedelta(days=30)
    unexpected = (await session.scalar(select(func.count()).select_from(PostureChange).where(
        PostureChange.customer_id == customer_id, PostureChange.detected_at >= since,
        PostureChange.expected.is_(False), PostureChange.severity_hint.in_(("critical", "high"))))) or 0
    pending = (await session.scalar(select(func.count()).select_from(ChangeRequest).where(
        ChangeRequest.customer_id == customer_id, ChangeRequest.status == "pending"))) or 0
    rules = len(await svc.list_rules(session, customer_id))
    now = datetime.now(UTC)
    items = await svc.list_context(session, customer_id)
    active = [i for i in items if svc.context_state(i, now) == "active"]
    ending = [i for i in active if i.valid_until and i.valid_until <= now + timedelta(days=2)]

    def pick(rows):
        return {"count": len(rows), "items": [{"id": r[0], "name": r[1]} for r in rows[:LIST]]}

    def n(rows, noun: str) -> str:
        return f"{len(rows)} {noun}{'s' if len(rows) != 1 else ''}"

    def verb(rows, word: str) -> str:
        """'looks' for one, 'look' for several."""
        return word + ("s" if len(rows) == 1 else "")

    actions = []
    if dcs:
        actions.append({"key": "dc", "tone": "t0", "etype": "host", **pick(dcs),
                        "title": f"Confirm {n(dcs, 'host')} that {verb(dcs, 'look')} like "
                                 + ("a domain controller" if len(dcs) == 1 else "domain controllers"),
                        "why": "Telemetry shows directory services on them but they are not labelled Tier 0. "
                               "Tier 0 needs SOC approval when a partner sets it."})
    if privileged:
        actions.append({"key": "priv", "tone": "cr", "etype": "identity", **pick(privileged),
                        "title": f"Give {n(privileged, 'privileged account')} an identity type",
                        "why": "They hold privileged directory roles, but nobody said who they are: IT admin, service "
                               "account, break glass, vendor?"})
    if important:
        actions.append({"key": "important", "tone": "cr", "etype": "host", **pick(important),
                        "title": f"Review criticality of {n(important, 'host')} that {verb(important, 'look')} "
                                 "important",
                        "why": "Telemetry found importance signals (roles, listeners, users) but they are "
                               "unlabelled or labelled standard / low."})
    if public:
        actions.append({"key": "public", "tone": "gap", "etype": "host", **pick(public),
                        "title": f"Label {n(public, 'internet-facing host')}",
                        "why": "They accept connections from outside and carry no business context yet."})
    if ending:
        actions.append({"key": "ending", "tone": "ok", "etype": None, "count": len(ending),
                        "items": [{"id": i.id, "name": i.title} for i in ending[:LIST]],
                        "title": f"{n(ending, 'time-bound context item')} {verb(ending, 'end')} within 2 days",
                        "why": "Extend them, or let them expire so what they explained stands out again."})
    return {"counts": counts, "crit": crit, "known": known, "labelled": labelled,
            "pct": round(100 * labelled / known) if known else None, "actions": actions,
            "unexpected_changes": unexpected, "pending": pending, "rules": rules, "active_context": len(active)}


async def pipeline(session, customer_ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, ScheduledJob]]:
    """The scheduled jobs per customer, by kind (collect / directory / publish)."""
    out: dict[uuid.UUID, dict[str, ScheduledJob]] = {cid: {} for cid in customer_ids}
    if not customer_ids:
        return out
    for j in (await session.scalars(select(ScheduledJob).where(ScheduledJob.customer_id.in_(customer_ids))
                                    .order_by(ScheduledJob.next_run_at))).all():
        out.setdefault(j.customer_id, {}).setdefault(j.kind, j)
    return out


def job_state(job: ScheduledJob | None, enabled: bool = True) -> tuple[str, str, str | None]:
    """(dot class, text, note) for one job in a pipeline cell."""
    if not enabled and job is None:
        return "off", "Off", None
    if job is None:
        return "off", "Not scheduled", None
    if job.status == "running":
        return "run", "Running", None
    if job.attempts:
        return "fail", f"Failing ({job.attempts}×)", (job.last_error or "")[:160] or None
    if job.last_error and not job.last_success_at:
        return "warn", "Error", (job.last_error or "")[:160]
    if job.last_success_at:
        return "ok", "ok", None
    return "off", "Waiting", None
