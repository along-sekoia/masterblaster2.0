"""REST API v1 (bearer tokens only). Same services, same row-level security as the web UI."""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from masterblaster.agents import service as agents
from masterblaster.business import services as svc
from masterblaster.business import vocabulary as v
from masterblaster.connectors import available
from masterblaster.connectors.base import Capability
from masterblaster.core import admin, tokens
from masterblaster.core.access import AccessContext, session_for
from masterblaster.core.entities import aliases_of
from masterblaster.core.models import Customer, Partner, Tenant
from masterblaster.core.tenancy import connector_for
from masterblaster.correlate import alerts as alert_view
from masterblaster.correlate import rules as detection
from masterblaster.machine import alert_links, recollect
from masterblaster.machine import queries as machine
from masterblaster.machine.collect import connector_customer
from masterblaster.publish import service as publish
from masterblaster.scheduler import service as scheduler
from masterblaster.scheduler.models import JobRun, ScheduledJob
from masterblaster.sources import queries as posture
from masterblaster.sources import service as sources

from .deps import api_context, engine_of, system_session

router = APIRouter(prefix="/api/v1", tags=["v1"])
EntityType = Literal["host", "identity", "application"]


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


# --- serializers --------------------------------------------------------------------------------------------------


def customer_out(customer: Customer, tenant: Tenant | None = None, partner: Partner | None = None) -> dict[str, Any]:
    return {"id": str(customer.id), "name": customer.name, "external_id": customer.external_id,
            "enabled": customer.enabled,
            "collect_enabled": customer.collect_enabled,
            "tenant": tenant.name if tenant else None, "partner": partner.name if partner else None,
            "partner_id": str(customer.partner_id) if customer.partner_id else None}


def label_out(label) -> dict[str, Any] | None:
    if label is None:
        return None
    return {f: getattr(label, f) for f in ("criticality", "asset_role", "identity_type", "trust", "sensitivity",
                                           "business_owner", "technical_owner", "department", "notes", "version")} | {
        "updated_at": _iso(label.updated_at), "updated_by": label.updated_by}


def entity_out(row: svc.EntityRow) -> dict[str, Any]:
    return {"type": row.entity_type, "id": str(row.entity.id), "customer_id": str(row.entity.customer_id),
            "display_name": row.entity.display_name, "effective_criticality": row.criticality,
            "labels": label_out(row.label)}


def request_out(req) -> dict[str, Any]:
    return {"id": str(req.id), "customer_id": str(req.customer_id), "action": req.action,
            "target_type": req.target_type,
            "target_id": str(req.target_id), "payload": req.payload, "reason": req.reason, "status": req.status,
            "requested_by": req.requested_by, "requested_at": _iso(req.requested_at), "decided_by": req.decided_by,
            "decided_at": _iso(req.decided_at), "decision_note": req.decision_note}


def rule_out(rule) -> dict[str, Any]:
    return {"id": str(rule.id), "customer_id": str(rule.customer_id), "who_kind": rule.who_kind,
            "who_value": rule.who_value,
            "target_kind": rule.target_kind, "target_value": rule.target_value, "how": rule.how,
            "valid_from": _iso(rule.valid_from), "valid_until": _iso(rule.valid_until), "reason": rule.reason,
            "version": rule.version, "created_by": rule.created_by, "updated_at": _iso(rule.updated_at)}


def context_out(item) -> dict[str, Any]:
    return {"id": str(item.id), "customer_id": str(item.customer_id), "kind": item.kind, "title": item.title,
            "body": item.body, "valid_from": _iso(item.valid_from), "valid_until": _iso(item.valid_until),
            "entities": item.entities, "countries": item.countries, "case_id": item.case_id,
            "state": svc.context_state(item), "version": item.version, "created_by": item.created_by}


def user_out(user) -> dict[str, Any]:
    return {"id": str(user.id), "email": user.email, "display_name": user.display_name, "active": user.is_active,
            "role": user.soc_role or user.partner_role,
            "partner_id": str(user.partner_id) if user.partner_id else None}


# --- who am I, vocabulary, customers ---------------------------------------------------------------------------------


@router.get("/me")
async def me(ctx: AccessContext = Depends(api_context)):
    return {"email": ctx.email, "role": ctx.role, "soc": ctx.is_soc,
            "partner_id": str(ctx.partner_id) if ctx.partner_id else None}


@router.get("/vocabulary")
async def vocabulary(ctx: AccessContext = Depends(api_context)):
    return {"criticality": v.CRITICALITY, "asset_roles": v.ASSET_ROLES, "identity_types": v.IDENTITY_TYPES,
            "sensitivity": v.SENSITIVITY, "app_trust": v.APP_TRUST, "context_kinds": v.CONTEXT_KINDS,
            "rule_who": v.RULE_WHO, "rule_target": v.RULE_TARGET, "logon_types": v.LOGON_TYPES,
            "label_fields": v.LABEL_FIELDS, "criticality_floor": v.CRITICALITY_FLOOR}


@router.get("/customers")
async def customers(request: Request, ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        rows = (await s.execute(select(Customer, Tenant, Partner).join(Tenant, Customer.tenant_id == Tenant.id)
                                .outerjoin(Partner, Customer.partner_id == Partner.id).order_by(Customer.name))).all()
    return [customer_out(*r) for r in rows]


# --- entities and labels ------------------------------------------------------------------------------------------


class EntityIn(BaseModel):
    type: EntityType
    value: str = Field(min_length=1, max_length=400)
    display_name: str | None = None
    extra_values: list[str] = []


@router.get("/customers/{customer_id}/entities")
async def list_entities(request: Request, customer_id: uuid.UUID, type: EntityType = "host", q: str | None = None,
                        limit: int = 200, ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return [entity_out(r) for r in await svc.list_entities(s, customer_id, type, q=q, limit=limit)]


@router.post("/customers/{customer_id}/entities", status_code=201)
async def add_entity(request: Request, customer_id: uuid.UUID, body: EntityIn,
                     ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        res = await svc.add_entity(s, ctx, customer_id, body.type, body.value, display_name=body.display_name,
                                   extra_values=body.extra_values)
        return {"id": str(res.entity.id), "created": res.created, "added_aliases": res.added_aliases,
                "conflicts": res.conflicts}


@router.get("/entities/{entity_type}/{entity_id}")
async def get_entity(request: Request, entity_type: EntityType, entity_id: uuid.UUID,
                     ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        entity = await svc.get_entity(s, entity_type, entity_id)
        label = await svc.label_for(s, entity_type, entity_id)
        aliases = await aliases_of(s, entity_type, entity_id)
        requests = await svc.requests_for(s, entity_id)
        return entity_out(svc.EntityRow(entity_type, entity, label)) | {
            "aliases": [{"type": a.alias_type, "value": a.value_raw} for a in aliases],
            "change_requests": [request_out(r) for r in requests]}


class LabelsIn(BaseModel):
    labels: dict[str, Any]
    reason: str | None = None


@router.patch("/entities/{entity_type}/{entity_id}/labels")
async def set_labels(request: Request, entity_type: EntityType, entity_id: uuid.UUID, body: LabelsIn,
                     ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        res = await svc.set_labels(s, ctx, entity_type, entity_id, body.labels, reason=body.reason)
        return {"applied": res.applied, "labels": label_out(res.label),
                "pending_approval": request_out(res.pending) if res.pending else None}


# --- expected-access rules ----------------------------------------------------------------------------------------


class RuleIn(BaseModel):
    who_kind: str
    who_value: str
    target_kind: str
    target_value: str
    reason: str
    how: list[str] = []
    valid_from: datetime | None = None
    valid_until: datetime | None = None


@router.get("/customers/{customer_id}/rules")
async def list_rules(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return [rule_out(r) for r in await svc.list_rules(s, customer_id)]


@router.post("/customers/{customer_id}/rules", status_code=201)
async def create_rule(request: Request, customer_id: uuid.UUID, body: RuleIn,
                      ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return rule_out(await svc.create_rule(s, ctx, customer_id, **body.model_dump()))


@router.delete("/rules/{rule_id}")
async def delete_rule(request: Request, rule_id: uuid.UUID, reason: str | None = None,
                      ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        req = await svc.delete_rule(s, ctx, rule_id, reason=reason)
        return {"deleted": req is None, "pending_approval": request_out(req) if req else None}


# --- time-bound context -------------------------------------------------------------------------------------------


class EntityRef(BaseModel):
    type: EntityType
    value: str


class ContextIn(BaseModel):
    kind: str
    title: str
    body: str | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    entities: list[EntityRef] = []
    countries: list[str] = []
    case_id: str | None = None


@router.get("/customers/{customer_id}/context")
async def list_context(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return [context_out(i) for i in await svc.list_context(s, customer_id)]


@router.post("/customers/{customer_id}/context", status_code=201)
async def create_context(request: Request, customer_id: uuid.UUID, body: ContextIn,
                         ctx: AccessContext = Depends(api_context)):
    data = body.model_dump()
    async with session_for(engine_of(request), ctx) as s:
        return context_out(await svc.create_context(s, ctx, customer_id, **data))


@router.post("/context/{item_id}/close")
async def close_context(request: Request, item_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return context_out(await svc.close_context(s, ctx, item_id))


# --- approvals ----------------------------------------------------------------------------------------------------


class DecisionIn(BaseModel):
    approve: bool
    note: str | None = None


@router.get("/approvals")
async def approvals(request: Request, ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return [request_out(r) for r in await svc.pending_requests(s)]


@router.post("/approvals/{request_id}")
async def decide(request: Request, request_id: uuid.UUID, body: DecisionIn,
                 ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return request_out(await svc.decide(s, ctx, request_id, approve=body.approve, note=body.note))


# --- my API tokens ------------------------------------------------------------------------------------------------


class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)


@router.get("/tokens")
async def list_tokens(request: Request, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return [{"id": str(t.id), "name": t.name, "prefix": t.prefix, "created_at": _iso(t.created_at),
                 "last_used_at": _iso(t.last_used_at), "revoked": t.revoked} for t in await tokens.list_tokens(s, ctx)]


@router.post("/tokens", status_code=201)
async def create_token(request: Request, body: TokenIn, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        row, token = await tokens.create_token(s, ctx, body.name)
        return {"id": str(row.id), "name": row.name, "token": token, "note": "shown once; store it now"}


@router.delete("/tokens/{token_id}")
async def revoke_token(request: Request, token_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        await tokens.revoke_token(s, ctx, token_id)
    return {"revoked": True}


# --- administration -----------------------------------------------------------------------------------------------


class TenantIn(BaseModel):
    name: str = ""
    siem_type: str
    settings: dict[str, Any] = {}


class PartnerIn(BaseModel):
    name: str


class CustomerUpdate(BaseModel):
    partner_id: uuid.UUID | None | Literal["keep"] = "keep"
    enabled: bool | None = None
    collect_enabled: bool | None = None


class UserIn(BaseModel):
    email: str
    password: str = Field(min_length=12)
    role: str
    partner_id: uuid.UUID | None = None
    display_name: str | None = None


class UserUpdate(BaseModel):
    active: bool


@router.get("/admin/tenants")
async def list_tenants(request: Request, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return [{"id": str(t.id), "name": t.name, "siem_type": t.siem_type, "settings": t.settings,
                 "allow_writes": t.allow_writes, "has_secrets": bool(t.secrets_encrypted)}
                for t in await admin.list_tenants(s, ctx)]


@router.get("/admin/connectors")
async def connectors(ctx: AccessContext = Depends(api_context)):
    ctx.require_soc_admin()
    return available()


@router.post("/admin/tenants", status_code=201)
async def create_tenant(request: Request, body: TenantIn, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        t, synced = await admin.create_tenant(s, request.app.state.box, ctx, name=body.name,
                                              siem_type=body.siem_type, settings=body.settings)
        return {"id": str(t.id), "name": t.name, "siem_type": t.siem_type, "allow_writes": t.allow_writes,
                "customers_found": len(synced.created) + len(synced.updated) + synced.unchanged}


@router.post("/admin/tenants/{tenant_id}/sync")
async def sync_tenant(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        res = await admin.sync_customers(s, request.app.state.box, ctx, tenant_id)
    return {"created": res.created, "updated": res.updated, "unchanged": res.unchanged, "missing": res.missing}


@router.get("/admin/partners")
async def list_partners(request: Request, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return [{"id": str(p.id), "name": p.name} for p in await admin.list_partners(s, ctx)]


@router.post("/admin/partners", status_code=201)
async def create_partner(request: Request, body: PartnerIn, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        p = await admin.create_partner(s, ctx, body.name)
        return {"id": str(p.id), "name": p.name}


@router.patch("/admin/customers/{customer_id}")
async def update_customer(request: Request, customer_id: uuid.UUID, body: CustomerUpdate,
                       ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        sc = await admin.update_customer(s, ctx, customer_id, partner_id=body.partner_id, enabled=body.enabled,
                                      collect_enabled=body.collect_enabled)
        return customer_out(sc)


class RecollectIn(BaseModel):
    days: float = 7


@router.post("/admin/customers/{customer_id}/recollect", status_code=202)
async def recollect_customer(request: Request, customer_id: uuid.UUID, body: RecollectIn,
                          ctx: AccessContext = Depends(api_context)):
    """Rebuild the customer's collected context from ``days`` back (cleared now, read again by the worker)."""
    async with system_session(request) as s:
        cleared = await recollect.recollect(s, ctx, customer_id, body.days)
    return {"days": max(1.0, min(body.days, recollect.MAX_DAYS)), "cleared": cleared}


def _job_out(j) -> dict[str, Any]:
    return {"job_key": j.job_key, "kind": j.kind, "customer_id": str(j.customer_id), "tenant_id": str(j.tenant_id),
            "source_id": str(j.source_id) if j.source_id else None, "status": j.status,
            "next_run_at": _iso(j.next_run_at), "lease_owner": j.lease_owner, "lease_until": _iso(j.lease_until),
            "attempts": j.attempts, "resumed": j.resumed, "last_started_at": _iso(j.last_started_at),
            "last_finished_at": _iso(j.last_finished_at), "last_success_at": _iso(j.last_success_at),
            "last_error": j.last_error, "last_result": j.last_result}


@router.get("/admin/jobs")
async def list_jobs(request: Request, tenant_id: uuid.UUID | None = None, ctx: AccessContext = Depends(api_context)):
    """The schedule (docs/SCHEDULER.md): every job, its next run, lease, failures and last outcome. SOC admins."""
    ctx.require_soc_admin()
    async with system_session(request) as s:
        q = select(ScheduledJob).order_by(ScheduledJob.next_run_at)
        if tenant_id:
            q = q.where(ScheduledJob.tenant_id == tenant_id)
        return [_job_out(j) for j in (await s.scalars(q)).all()]


@router.post("/admin/jobs/{job_key}/run", status_code=202)
async def run_job_now(request: Request, job_key: str, ctx: AccessContext = Depends(api_context)):
    """Run a job now (the worker is woken by the database notification)."""
    ctx.require_soc_admin()
    if not await scheduler.run_now(engine_of(request), job_key):
        raise LookupError("job not found")
    return {"job_key": job_key, "queued": True}


@router.get("/admin/jobs/{job_key}/runs")
async def job_runs(request: Request, job_key: str, limit: int = 50, ctx: AccessContext = Depends(api_context)):
    """A job's recent runs (30 days kept): duration, outcome, what it did (records, SOL runs / pages / splits)."""
    ctx.require_soc_admin()
    async with system_session(request) as s:
        runs = (await s.scalars(select(JobRun).where(JobRun.job_key == job_key)
                                .order_by(JobRun.finished_at.desc()).limit(max(1, min(limit, 500))))).all()
    return [{"started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at), "seconds": r.seconds,
             "ok": r.ok, "error": r.error, "result": r.result} for r in runs]


@router.get("/admin/users")
async def list_users(request: Request, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return [user_out(u) for u in await admin.list_users(s, ctx)]


@router.post("/admin/users", status_code=201)
async def create_user(request: Request, body: UserIn, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return user_out(await admin.add_user(s, ctx, **body.model_dump()))


@router.patch("/admin/users/{user_id}")
async def update_user(request: Request, user_id: uuid.UUID, body: UserUpdate,
                      ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return user_out(await admin.set_user_active(s, ctx, user_id, body.active))


# --- publishing (SOC admin) ---------------------------------------------------------------------------------------


class TenantSwitches(BaseModel):
    allow_writes: bool | None = None
    send_enabled: bool | None = None


@router.patch("/admin/tenants/{tenant_id}")
async def tenant_switches(request: Request, tenant_id: uuid.UUID, body: TenantSwitches,
                          ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        t = await publish.set_tenant_switches(s, ctx, tenant_id, allow_writes=body.allow_writes,
                                              send_enabled=body.send_enabled)
        return {"id": str(t.id), "allow_writes": t.allow_writes, "send_enabled": t.send_enabled}


@router.get("/admin/customers/{customer_id}/publishing")
async def publishing_status(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    ctx.require_soc_admin()
    async with system_session(request) as s:
        st = await publish.status(s, customer_id)
    dest = st["destination"]
    return {"sending": not st["blockers"], "blockers": st["blockers"], "pending": st["pending"], "sent": st["sent"],
            "destination": {"reference": dest.reference, "provisioned_at": _iso(dest.provisioned_at),
                            "provisioned_by": dest.provisioned_by, "has_key": bool(dest.secret_encrypted)}
            if dest else None,
            "retrying": {"attempts": st["retrying"].attempts, "last_error": st["retrying"].last_error,
                         "next_attempt_at": _iso(st["retrying"].next_attempt_at)} if st["retrying"] else None,
            "snapshots": [{"id": r.id, "trigger": r.trigger, "total": r.total, "started_at": _iso(r.started_at),
                           "delivered_at": _iso(r.delivered_at), "verify_status": r.verify_status,
                           "verified_count": r.verified_count, "verify_detail": r.verify_detail}
                          for r in st["runs"]]}


@router.get("/admin/customers/{customer_id}/publishing/plan")
async def publishing_plan(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        plan = await publish.plan_destination(s, request.app.state.box, ctx, customer_id)
    return {"exists": plan.exists, "to_create": plan.to_create, "notes": plan.notes, "ready": plan.ready}


@router.post("/admin/customers/{customer_id}/publishing/provision")
async def publishing_provision(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return {"reference": await publish.provision(s, request.app.state.box, ctx, customer_id)}


@router.post("/admin/customers/{customer_id}/publishing/snapshot")
async def publishing_snapshot(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return {"snapshot_id": await publish.request_snapshot(s, ctx, customer_id)}


@router.get("/admin/customers/{customer_id}/publishing/preview")
async def publishing_preview(request: Request, customer_id: uuid.UUID, limit: int = 50,
                             ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return await publish.preview(s, ctx, customer_id, limit=min(max(limit, 1), 500))


# --- Machine Derived (observed access) ----------------------------------------------------------------------------


@router.get("/entities/{entity_type}/{entity_id}/observed")
async def observed(request: Request, entity_type: Literal["host", "identity"], entity_id: uuid.UUID, window: int = 30,
                   ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        await svc.get_entity(s, entity_type, entity_id)               # 404 if missing or another partner's
        if entity_type == "host":
            return await machine.host_context(s, entity_id, window)
        return await machine.identity_context(s, entity_id, window)


@router.get("/blast/{entity_type}/{entity_id}")
async def blast(request: Request, entity_type: Literal["host", "identity"], entity_id: uuid.UUID, window: int = 90,
                ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        await svc.get_entity(s, entity_type, entity_id)
        if entity_type == "host":
            return await machine.blast_from_host(s, entity_id, window)
        return await machine.blast_from_identity(s, entity_id, window)


# --- posture (BloodHound) ------------------------------------------------------------------------------------------


@router.get("/entities/{entity_type}/{entity_id}/posture")
async def entity_posture(request: Request, entity_type: Literal["host", "identity"], entity_id: uuid.UUID,
                         days: int = 90, ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        await svc.get_entity(s, entity_type, entity_id)
        return await posture.entity_posture(s, entity_id, days)


@router.get("/customers/{customer_id}/posture-changes")
async def posture_changes(request: Request, customer_id: uuid.UUID, days: int = 30,
                          ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return [posture.change_out(c) for c in await posture.customer_changes(s, customer_id, days=days)]


@router.get("/customers/{customer_id}/alerts")
async def alerts(request: Request, customer_id: uuid.UUID, days: int = 7, ctx: AccessContext = Depends(api_context)):
    """READ: the customer's recent SIEM alerts."""
    async with session_for(engine_of(request), ctx) as s:
        customer, connector = await _alert_source(request, s, customer_id)
    return await asyncio.to_thread(connector.list_alerts, connector_customer(customer), min(max(days, 1), 30), 100)


@router.get("/customers/{customer_id}/alerts/{alert_id}/context")
async def alert_context(request: Request, customer_id: uuid.UUID, alert_id: str,
                        ctx: AccessContext = Depends(api_context)):
    """READ: one alert's subjects judged against business context at the alert's time."""
    async with session_for(engine_of(request), ctx) as s:
        customer, connector = await _alert_source(request, s, customer_id)
        subjects = await alert_links.stored_subjects(s, customer_id, alert_id)   # collected: no SIEM search
    if subjects is None:
        subjects = await asyncio.to_thread(connector.alert_subjects, connector_customer(customer), alert_id)
    async with session_for(engine_of(request), ctx) as s:
        return await alert_view.alert_context(s, customer_id, subjects)


async def _alert_source(request: Request, s, customer_id: uuid.UUID):
    customer = await s.get(Customer, customer_id)
    if customer is None:
        raise LookupError("customer not found")
    connector = connector_for(await s.get(Tenant, customer.tenant_id), request.app.state.box)
    if Capability.ALERTS not in connector.capabilities():
        raise LookupError("this tenant does not offer alerts")
    return customer, connector


@router.get("/customers/{customer_id}/groups")
async def groups(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """Directory groups (BloodHound): member counts, privileged first."""
    async with session_for(engine_of(request), ctx) as s:
        return await posture.customer_groups(s, customer_id)


@router.get("/customers/{customer_id}/groups/members")
async def group_members(request: Request, customer_id: uuid.UUID, group: str,
                        ctx: AccessContext = Depends(api_context)):
    async with session_for(engine_of(request), ctx) as s:
        return await posture.group_members(s, customer_id, group)


class SourceIn(BaseModel):
    kind: Literal["bloodhound_ce"]            # Entra state comes from BloodHound, Entra changes from the SIEM
    name: str = ""
    settings: dict[str, Any]


class SourceUpdate(BaseModel):
    active: bool | None = None
    membership_alerts: Literal["all", "privileged"] | None = None    # BloodHound: which group changes alert


def source_out(src) -> dict[str, Any]:
    return {"id": str(src.id), "customer_id": str(src.customer_id), "kind": src.kind, "name": src.name,
            "settings": src.settings, "has_secrets": bool(src.secrets_encrypted), "enabled": src.enabled,
            "last_run": _iso(src.last_run), "last_error": src.last_error,
            "last_stats": src.last_stats}


@router.get("/admin/customers/{customer_id}/sources")
async def list_sources(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    ctx.require_soc_admin()
    async with system_session(request) as s:
        return [source_out(x) for x in await posture.customer_sources(s, customer_id)]


@router.post("/admin/customers/{customer_id}/sources", status_code=201)
async def add_source(request: Request, customer_id: uuid.UUID, body: SourceIn,
                     ctx: AccessContext = Depends(api_context)):
    async with system_session(request) as s:
        return source_out(await sources.add_source(s, request.app.state.box, ctx, customer_id, kind=body.kind,
                                                   name=body.name, settings=body.settings))


@router.patch("/admin/sources/{source_id}")
async def update_source(request: Request, source_id: uuid.UUID, body: SourceUpdate,
                        ctx: AccessContext = Depends(api_context)):
    ctx.require_soc_admin()
    async with system_session(request) as s:
        row = None
        if body.active is not None:
            row = await sources.set_source_enabled(s, ctx, source_id, body.active)
        if body.membership_alerts is not None:
            row = await sources.set_membership_alerts(s, ctx, source_id, body.membership_alerts)
        if row is None:
            row = await s.get(sources.CustomerSource, source_id)
            if row is None:
                raise LookupError("source not found")
        return source_out(row)


@router.post("/admin/sources/{source_id}/run")
async def run_source(request: Request, source_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """Pull now (reads the source; records a posture snapshot)."""
    ctx.require_soc_admin()
    res = await sources.run_source(engine_of(request), request.app.state.box, source_id)
    return {"changes": res.changes, "error": res.error, "stats": res.stats}


# --- detection rules (SOC admin) -------------------------------------------------------------------------------------


@router.get("/admin/tenants/{tenant_id}/rules")
async def rules_preview(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """Starter rules rendered for this SIEM (no platform call)."""
    async with system_session(request) as s:
        r = await detection.render(s, request.app.state.box, ctx, tenant_id)
    return {"siem_type": r["tenant"].siem_type, "can_apply": r["can_apply"], "rules": r["rules"],
            "artifacts": r["artifacts"]}


@router.post("/admin/tenants/{tenant_id}/rules/apply")
async def rules_apply(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """PLATFORM WRITE: create or update the starter rules in the SIEM (refused unless platform writes are on)."""
    async with system_session(request) as s:
        return {"applied": await detection.apply(s, request.app.state.box, ctx, tenant_id)}


class SwitchIn(BaseModel):
    name: str = Field(min_length=1, max_length=300)     # starter rule name, or SIEM rule id for runbooks
    enabled: bool


@router.get("/admin/tenants/{tenant_id}/settings/starter-rules")
async def starter_rule_settings(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """On / off per starter rule for this tenant."""
    ctx.require_soc_admin()
    async with system_session(request) as s:
        tenant = await s.get(Tenant, tenant_id)
        if tenant is None:
            raise LookupError("Tenant not found")
        return detection.starter_states(tenant)


@router.put("/admin/tenants/{tenant_id}/settings/starter-rules")
async def starter_rule_switch(request: Request, tenant_id: uuid.UUID, body: SwitchIn,
                              ctx: AccessContext = Depends(api_context)):
    """Turn one starter rule on / off. Saved; applied in the SIEM at once when platform writes are on."""
    async with system_session(request) as s:
        msg = await detection.set_starter_rule(s, request.app.state.box, ctx, tenant_id, body.name, body.enabled)
    return {"result": msg}


@router.get("/admin/tenants/{tenant_id}/settings/runbooks")
async def runbook_settings(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """On / off per SIEM rule id: whether its runbook carries MasterBlaster's block."""
    ctx.require_soc_admin()
    async with system_session(request) as s:
        tenant = await s.get(Tenant, tenant_id)
        if tenant is None:
            raise LookupError("Tenant not found")
        return agents.runbook_states(tenant)


@router.put("/admin/tenants/{tenant_id}/settings/runbooks")
async def runbook_switch(request: Request, tenant_id: uuid.UUID, body: SwitchIn,
                         ctx: AccessContext = Depends(api_context)):
    """Turn one rule's runbook block on / off (``name`` = the SIEM rule id). Applied at once when writes are on."""
    async with system_session(request) as s:
        return {"result": await agents.set_runbook(s, request.app.state.box, ctx, tenant_id, body.name,
                                                   body.enabled)}


# --- AI agents and pilot (SOC admin) ---------------------------------------------------------------------------------


@router.get("/admin/tenants/{tenant_id}/agent-guidance")
async def agent_guidance(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """Rendered agent instructions and runbook block for this SIEM (no platform call)."""
    async with system_session(request) as s:
        d = await agents.render(s, request.app.state.box, ctx, tenant_id)
    return {k: d[k] for k in ("instructions", "runbook_block", "guidance_apply", "runbooks", "guidance_version")}


@router.post("/admin/tenants/{tenant_id}/agent-guidance/apply")
async def agent_guidance_apply(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """PLATFORM WRITE where supported (Elastic AI Assistant system prompt). Sekoia: paste the instructions by hand."""
    async with system_session(request) as s:
        return {"result": await agents.apply_guidance(s, request.app.state.box, ctx, tenant_id)}


@router.get("/admin/tenants/{tenant_id}/rules-catalog")
async def rules_catalog(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    """Read: the SIEM's detection rules that can carry a runbook."""
    async with system_session(request) as s:
        return await agents.list_rules(s, request.app.state.box, ctx, tenant_id)


class RunbooksIn(BaseModel):
    rule_uuids: list[str] = Field(min_length=1, max_length=200)
    remove: bool = False


@router.post("/admin/tenants/{tenant_id}/runbooks")
async def runbooks(request: Request, tenant_id: uuid.UUID, body: RunbooksIn, ctx: AccessContext = Depends(api_context)):
    """PLATFORM WRITE: add (or remove) MasterBlaster's managed block in the chosen rules' runbooks."""
    async with system_session(request) as s:
        return await agents.apply_runbooks(s, request.app.state.box, ctx, tenant_id, body.rule_uuids,
                                           remove=body.remove)


@router.get("/admin/customers/{customer_id}/pilot/readiness")
async def pilot_readiness(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(api_context)):
    ctx.require_soc_admin()
    async with system_session(request) as s:
        return await agents.readiness(s, customer_id)


@router.get("/admin/customers/{customer_id}/pilot/evidence")
async def pilot_evidence(request: Request, customer_id: uuid.UUID, days: int = 7,
                         ctx: AccessContext = Depends(api_context)):
    """Read: the AI agent's verdicts on this customer's alerts, and how many cite MasterBlaster context."""
    async with system_session(request) as s:
        return await agents.evidence(s, request.app.state.box, ctx, customer_id, min(max(days, 1), 30))
