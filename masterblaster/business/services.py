"""Business Context services: labels, expected-access rules, time-bound context, SOC approvals.

Every function takes the caller's ``AccessContext`` and a session opened with ``core.access.session_for`` (so
row-level security already hides other partners' data); edits additionally call ``ctx.require_edit(customer)``.
Partner changes that need SOC approval (tier0/critical criticality, break-glass identities, rule deletions) become
a ``ChangeRequest`` and take effect only when approved.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.access import AccessContext, AccessDenied
from masterblaster.core.audit import Actor, record
from masterblaster.core.entities import ENTITY_MODELS, resolve, upsert
from masterblaster.core.models import Alias

from . import vocabulary as v
from .models import AccessRule, ChangeRequest, ContextItem, EntityLabel


class BusinessError(ValueError):
    pass


class NotFound(LookupError):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


def _require_soc_editor(ctx: AccessContext) -> None:
    if not (ctx.is_soc and ctx.role in ("editor", "admin")):
        raise AccessDenied(f"{ctx.email} cannot approve changes")


# --- labels ---------------------------------------------------------------------------------------------------


async def get_entity(session: AsyncSession, entity_type: str, entity_id: uuid.UUID):
    if entity_type not in ENTITY_MODELS:
        raise BusinessError(f"unknown entity type {entity_type!r}")
    entity = await session.get(ENTITY_MODELS[entity_type], entity_id)
    if entity is None:          # missing, or hidden by row-level security
        raise NotFound(f"{entity_type} not found")
    return entity


async def label_for(session: AsyncSession, entity_type: str, entity_id: uuid.UUID) -> EntityLabel | None:
    return await session.scalar(select(EntityLabel).where(EntityLabel.entity_type == entity_type,
                                                          EntityLabel.entity_id == entity_id))


def _validate_labels(entity_type: str, changes: dict[str, Any]) -> dict[str, Any]:
    allowed = v.LABEL_FIELDS[entity_type]
    unknown = set(changes) - set(allowed)
    if unknown:
        raise BusinessError(f"{entity_type} has no label(s) {sorted(unknown)}; allowed: {list(allowed)}")
    clean: dict[str, Any] = {}
    vocab = {"criticality": v.CRITICALITY, "asset_role": v.ASSET_ROLES, "identity_type": v.IDENTITY_TYPES,
             "trust": v.APP_TRUST}
    for key, value in changes.items():
        if key == "sensitivity":
            values = sorted(set(value or []))
            bad = [s for s in values if s not in v.SENSITIVITY]
            if bad:
                raise BusinessError(f"unknown sensitivity {bad}; allowed: {list(v.SENSITIVITY)}")
            clean[key] = values
        elif key in vocab:
            if value in (None, ""):
                clean[key] = None
            elif value not in vocab[key]:
                raise BusinessError(f"{key} must be one of {list(vocab[key])}")
            else:
                clean[key] = value
        else:
            clean[key] = (str(value).strip() or None) if value is not None else None
    return clean


def _label_view(label: EntityLabel) -> dict[str, Any]:
    return {f: getattr(label, f) for f in ("criticality", "asset_role", "identity_type", "trust", "sensitivity",
                                           "business_owner", "technical_owner", "department", "notes")}


async def _apply_labels(session: AsyncSession, actor: Actor, customer_id: uuid.UUID, entity_type: str,
                        entity_id: uuid.UUID, changes: dict[str, Any]) -> EntityLabel:
    label = await label_for(session, entity_type, entity_id)
    if label is None:
        label = EntityLabel(customer_id=customer_id, entity_type=entity_type, entity_id=entity_id, sensitivity=[],
                            version=0)
        session.add(label)
        await session.flush()
    before = _label_view(label)
    for key, value in changes.items():
        setattr(label, key, value)
    after = _label_view(label)
    if after != before:
        label.version = (label.version or 0) + 1
        label.updated_at, label.updated_by = _now(), actor.label
        diff_before = {k: before[k] for k in after if after[k] != before[k]}
        record(session, actor, "set_labels", entity_type, entity_id, customer_id=customer_id, before=diff_before,
               after={k: after[k] for k in diff_before})
    await session.flush()
    return label


@dataclass
class LabelResult:
    label: EntityLabel | None
    applied: dict[str, Any] = field(default_factory=dict)
    pending: ChangeRequest | None = None


async def set_labels(session: AsyncSession, ctx: AccessContext, entity_type: str, entity_id: uuid.UUID,
                     changes: dict[str, Any], *, reason: str | None = None) -> LabelResult:
    entity = await get_entity(session, entity_type, entity_id)
    ctx.require_edit(entity.customer_id)
    clean = _validate_labels(entity_type, changes)
    gated = {k: val for k, val in clean.items() if v.needs_soc_approval(k, val, is_soc=ctx.is_soc)}
    immediate = {k: val for k, val in clean.items() if k not in gated}
    result = LabelResult(label=await label_for(session, entity_type, entity_id))
    if immediate:
        result.label = await _apply_labels(session, ctx.actor, entity.customer_id, entity_type, entity_id, immediate)
        result.applied = immediate
    if gated:
        await session.execute(update(ChangeRequest).where(       # a newer request replaces an older pending one
            ChangeRequest.target_id == entity_id, ChangeRequest.action == "set_labels",
            ChangeRequest.status == "pending").values(status="superseded"))
        req = ChangeRequest(customer_id=entity.customer_id, action="set_labels", target_type=entity_type,
                            target_id=entity_id, payload=gated, reason=reason, requested_by=ctx.email)
        session.add(req)
        await session.flush()
        record(session, ctx.actor, "request_approval", entity_type, entity_id, customer_id=entity.customer_id,
               after={"change_request": str(req.id), "fields": gated})
        result.pending = req
    return result


# --- access rules -------------------------------------------------------------------------------------------------


def _dt(value) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


async def _rule_values(session, customer_id, who_kind, who_value, target_kind, target_value) -> tuple[str, str]:
    if who_kind not in v.RULE_WHO:
        raise BusinessError(f"who must be one of {list(v.RULE_WHO)}")
    if target_kind not in v.RULE_TARGET:
        raise BusinessError(f"target must be one of {list(v.RULE_TARGET)}")
    who_value, target_value = (who_value or "").strip(), (target_value or "").strip()
    if who_kind == "identity_type" and who_value not in v.IDENTITY_TYPES:
        raise BusinessError(f"identity type must be one of {list(v.IDENTITY_TYPES)}")
    if who_kind == "identity":
        found = await resolve(session, customer_id, "identity", who_value)
        if not found.known:
            raise BusinessError(f"unknown identity {who_value!r} in this customer")
        who_value = str(found.entity.id)
    if who_kind == "group" and not who_value:
        raise BusinessError("group name is required")
    if target_kind == "asset_role" and target_value not in v.ASSET_ROLES:
        raise BusinessError(f"asset role must be one of {list(v.ASSET_ROLES)}")
    if target_kind == "criticality" and target_value not in v.CRITICALITY:
        raise BusinessError(f"criticality must be one of {list(v.CRITICALITY)}")
    if target_kind in ("host", "application"):
        found = await resolve(session, customer_id, target_kind, target_value)
        if not found.known:
            raise BusinessError(f"unknown {target_kind} {target_value!r} in this customer")
        target_value = str(found.entity.id)
    return who_value, target_value


def _rule_view(rule: AccessRule) -> dict[str, Any]:
    return {"who": f"{rule.who_kind}:{rule.who_value}", "target": f"{rule.target_kind}:{rule.target_value}",
            "how": rule.how, "valid_from": rule.valid_from, "valid_until": rule.valid_until, "reason": rule.reason}


async def create_rule(session: AsyncSession, ctx: AccessContext, customer_id: uuid.UUID, *, who_kind: str,
                      who_value: str, target_kind: str, target_value: str, reason: str, how=None,
                      valid_from=None, valid_until=None) -> AccessRule:
    ctx.require_edit(customer_id)
    if not (reason or "").strip():
        raise BusinessError("a reason is required: it is shown to analysts and the AI agent")
    how = sorted(set(how or []))
    if any(h not in v.LOGON_TYPES for h in how):
        raise BusinessError(f"how must be among {list(v.LOGON_TYPES)}")
    who_value, target_value = await _rule_values(session, customer_id, who_kind, who_value, target_kind, target_value)
    rule = AccessRule(customer_id=customer_id, who_kind=who_kind, who_value=who_value, target_kind=target_kind,
                      target_value=target_value, how=how, valid_from=_dt(valid_from), valid_until=_dt(valid_until),
                      reason=reason.strip(), created_by=ctx.email, updated_by=ctx.email)
    if rule.valid_from and rule.valid_until and rule.valid_until <= rule.valid_from:
        raise BusinessError("valid_until must be after valid_from")
    session.add(rule)
    await session.flush()
    record(session, ctx.actor, "create", "access_rule", rule.id, customer_id=customer_id, after=_rule_view(rule))
    return rule


async def get_rule(session: AsyncSession, rule_id: uuid.UUID) -> AccessRule:
    rule = await session.get(AccessRule, rule_id)
    if rule is None or rule.deleted:
        raise NotFound("rule not found")
    return rule


async def delete_rule(session: AsyncSession, ctx: AccessContext, rule_id: uuid.UUID,
                      reason: str | None = None) -> ChangeRequest | None:
    """SOC deletes immediately; a partner's deletion waits for SOC approval."""
    rule = await get_rule(session, rule_id)
    ctx.require_edit(rule.customer_id)
    if not ctx.is_soc:
        req = ChangeRequest(customer_id=rule.customer_id, action="delete_rule", target_type="access_rule",
                            target_id=rule.id, payload={}, reason=reason, requested_by=ctx.email)
        session.add(req)
        await session.flush()
        record(session, ctx.actor, "request_approval", "access_rule", rule.id, customer_id=rule.customer_id,
               after={"change_request": str(req.id), "action": "delete_rule"})
        return req
    await _delete_rule(session, ctx.actor, rule)
    return None


async def _delete_rule(session: AsyncSession, actor: Actor, rule: AccessRule) -> None:
    rule.deleted, rule.version = True, rule.version + 1
    rule.updated_at, rule.updated_by = _now(), actor.label
    record(session, actor, "delete", "access_rule", rule.id, customer_id=rule.customer_id, before=_rule_view(rule))


async def list_rules(session: AsyncSession, customer_id: uuid.UUID) -> list[AccessRule]:
    return list((await session.scalars(select(AccessRule).where(
        AccessRule.customer_id == customer_id, AccessRule.deleted.is_(False)).order_by(AccessRule.created_at))).all())


# --- time-bound context -----------------------------------------------------------------------------------------


_COUNTRY = re.compile(r"^[A-Z]{2}$")
WINDOW_REQUIRED = {"maintenance_window", "travel", "change_project"}


async def _resolve_entities(session, customer_id, entities: list[dict[str, str]]) -> list[dict[str, str]]:
    out = []
    for e in entities or []:
        found = await resolve(session, customer_id, e["type"], e["value"])
        if not found.known:
            raise BusinessError(f"unknown {e['type']} {e['value']!r} in this customer")
        out.append({"type": e["type"], "id": str(found.entity.id), "name": found.entity.display_name})
    return out


def _context_view(item: ContextItem) -> dict[str, Any]:
    return {"kind": item.kind, "title": item.title, "valid_from": item.valid_from, "valid_until": item.valid_until,
            "entities": item.entities, "countries": item.countries, "case_id": item.case_id, "closed": item.closed}


async def create_context(session: AsyncSession, ctx: AccessContext, customer_id: uuid.UUID, *, kind: str, title: str,
                         body: str | None = None, valid_from=None, valid_until=None,
                         entities: list[dict[str, str]] | None = None, countries: list[str] | None = None,
                         case_id: str | None = None) -> ContextItem:
    ctx.require_edit(customer_id)
    if kind not in v.CONTEXT_KINDS:
        raise BusinessError(f"kind must be one of {list(v.CONTEXT_KINDS)}")
    if not (title or "").strip():
        raise BusinessError("title is required")
    start, end = _dt(valid_from), _dt(valid_until)
    if kind in WINDOW_REQUIRED and not end:
        raise BusinessError(f"{kind} needs an end (valid_until)")
    if start and end and end <= start:
        raise BusinessError("valid_until must be after valid_from")
    resolved = await _resolve_entities(session, customer_id, entities or [])
    countries = sorted({c.strip().upper() for c in countries or [] if c.strip()})
    if any(not _COUNTRY.match(c) for c in countries):
        raise BusinessError("countries are two-letter ISO codes (e.g. FR, PE)")
    if kind == "travel" and (not countries or not any(e["type"] == "identity" for e in resolved)):
        raise BusinessError("travel needs at least one identity and one country")
    if kind == "open_case" and not (case_id or "").strip():
        raise BusinessError("open_case needs the SIEM case id")
    item = ContextItem(customer_id=customer_id, kind=kind, title=title.strip(), body=(body or "").strip() or None,
                       valid_from=start, valid_until=end, entities=resolved, countries=countries,
                       case_id=(case_id or "").strip() or None, created_by=ctx.email, updated_by=ctx.email)
    session.add(item)
    await session.flush()
    record(session, ctx.actor, "create", "context_item", item.id, customer_id=customer_id, after=_context_view(item))
    return item


async def close_context(session: AsyncSession, ctx: AccessContext, item_id: uuid.UUID) -> ContextItem:
    item = await session.get(ContextItem, item_id)
    if item is None:
        raise NotFound("context item not found")
    ctx.require_edit(item.customer_id)
    if not item.closed:
        item.closed, item.version = True, item.version + 1
        item.updated_at, item.updated_by = _now(), ctx.email
        record(session, ctx.actor, "close", "context_item", item.id, customer_id=item.customer_id)
    return item


def context_state(item: ContextItem, now: datetime | None = None) -> str:
    now = now or _now()
    if item.closed:
        return "closed"
    if item.valid_until and item.valid_until <= now:
        return "expired"
    if item.valid_from and item.valid_from > now:
        return "scheduled"
    return "active"


async def list_context(session: AsyncSession, customer_id: uuid.UUID) -> list[ContextItem]:
    return list((await session.scalars(select(ContextItem).where(ContextItem.customer_id == customer_id)
                                       .order_by(ContextItem.created_at.desc()))).all())


# --- approvals -----------------------------------------------------------------------------------------------------


async def pending_requests(session: AsyncSession) -> list[ChangeRequest]:
    return list((await session.scalars(select(ChangeRequest).where(ChangeRequest.status == "pending")
                                       .order_by(ChangeRequest.requested_at))).all())


async def decide(session: AsyncSession, ctx: AccessContext, request_id: uuid.UUID, *, approve: bool,
                 note: str | None = None) -> ChangeRequest:
    _require_soc_editor(ctx)
    req = await session.get(ChangeRequest, request_id)
    if req is None or req.status != "pending":
        raise NotFound("no pending change request with that id")
    req.status = "approved" if approve else "rejected"
    req.decided_by, req.decided_at, req.decision_note = ctx.email, _now(), note
    requester = Actor(label=f"{req.requested_by} (approved by {ctx.email})")
    if approve and req.action == "set_labels":
        await _apply_labels(session, requester, req.customer_id, req.target_type, req.target_id, req.payload)
    elif approve and req.action == "delete_rule":
        await _delete_rule(session, requester, await get_rule(session, req.target_id))
    record(session, ctx.actor, "approve" if approve else "reject", "change_request", req.id,
           customer_id=req.customer_id,
           after={"action": req.action, "target": str(req.target_id), "note": note})
    return req


# --- entities (curation view) ----------------------------------------------------------------------------------


@dataclass
class EntityRow:
    entity_type: str
    entity: Any
    label: EntityLabel | None

    @property
    def criticality(self) -> str:
        return v.effective_criticality(self.label.criticality if self.label else None,
                                       self.label.identity_type if self.label else None)


async def list_entities(session: AsyncSession, customer_id: uuid.UUID, entity_type: str, *, q: str | None = None,
                        limit: int = 200) -> list[EntityRow]:
    if entity_type not in ENTITY_MODELS:
        raise BusinessError(f"unknown entity type {entity_type!r}")
    model = ENTITY_MODELS[entity_type]
    stmt = (select(model, EntityLabel).outerjoin(EntityLabel, (EntityLabel.entity_id == model.id)
                                                 & (EntityLabel.entity_type == entity_type))
            .where(model.customer_id == customer_id).order_by(model.display_name).limit(min(max(limit, 1), 1000)))
    if q and q.strip():
        needle = f"%{q.strip().lower()}%"
        stmt = stmt.where(model.display_name.ilike(needle) | model.id.in_(
            select(Alias.entity_id).where(Alias.entity_type == entity_type, Alias.value_norm.like(needle))))
    return [EntityRow(entity_type, e, lab) for e, lab in (await session.execute(stmt)).all()]


async def add_entity(session: AsyncSession, ctx: AccessContext, customer_id: uuid.UUID, entity_type: str, value: str,
                     *, display_name: str | None = None, extra_values: list[str] | None = None):
    ctx.require_edit(customer_id)
    if entity_type not in ENTITY_MODELS:
        raise BusinessError(f"unknown entity type {entity_type!r}")
    if not (value or "").strip():
        raise BusinessError("a name or identifier is required")
    return await upsert(session, ctx.actor, customer_id, entity_type, value.strip(),
                        display_name=(display_name or "").strip() or None,
                        extra_values=[x.strip() for x in extra_values or [] if x.strip()])


async def requests_for(session: AsyncSession, target_id: uuid.UUID) -> list[ChangeRequest]:
    return list((await session.scalars(select(ChangeRequest).where(ChangeRequest.target_id == target_id)
                                       .order_by(ChangeRequest.requested_at.desc()))).all())
