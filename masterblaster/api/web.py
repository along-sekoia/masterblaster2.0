"""Server-rendered web UI. Every POST form carries a CSRF token; every page uses the signed-in user's access."""
from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select

from masterblaster import __version__
from masterblaster.agents import service as agents
from masterblaster.business import services as svc
from masterblaster.business import vocabulary as v
from masterblaster.business.models import ChangeRequest
from masterblaster.connectors import available
from masterblaster.connectors.base import Capability
from masterblaster.connectors.registry import connector_class
from masterblaster.core import admin, tokens
from masterblaster.core.access import AccessContext, authenticate, session_for
from masterblaster.core.entities import ENTITY_MODELS, aliases_of
from masterblaster.core.models import Customer, Partner, Tenant
from masterblaster.core.tenancy import connector_for
from masterblaster.correlate import alerts as alert_view
from masterblaster.correlate import rules as detection
from masterblaster.machine import alert_links, recollect
from masterblaster.machine import queries as machine
from masterblaster.machine.collect import connector_customer
from masterblaster.publish import service as publish
from masterblaster.scheduler import service as scheduler
from masterblaster.scheduler.models import ScheduledJob
from masterblaster.sources import queries as posture
from masterblaster.sources import service as sources
from masterblaster.sources.models import CustomerSource

from . import overview, views
from .deps import check_csrf, csrf_token, engine_of, sign_in, system_session, ui_context, user_session

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
_STATIC = Path(__file__).parent / "static"
_ASSETS = b"".join(p.read_bytes() for p in sorted(_STATIC.iterdir()) if p.is_file())
ASSET_VERSION = hashlib.sha256(_ASSETS).hexdigest()[:10]     # cache-busting: changes whenever a static file does
templates.env.globals.update(version=__version__, asset_v=ASSET_VERSION, v=v, state=svc.context_state)


def _as_dt(value) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _ago(value) -> str:
    """'12 min ago', '3 h ago', '5 d ago', 'in 2 d'; dates older than 60 days as the date."""
    when = _as_dt(value)
    if when is None:
        return str(value or "")
    secs = (datetime.now(UTC) - when).total_seconds()
    future, secs = secs < 0, abs(secs)
    if secs >= 60 * 86400:
        return when.strftime("%Y-%m-%d")
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if secs >= size:
            n = int(secs // size)
            return f"in {n} {unit}" if future else f"{n} {unit} ago"
    return "soon" if future else "just now"


def _utc(value, iso: bool = False) -> str:
    when = _as_dt(value)
    if when is None:
        return str(value or "")
    when = when.astimezone(UTC)
    return when.isoformat(timespec="seconds") if iso else when.strftime("%Y-%m-%d %H:%M")


templates.env.filters.update(ago=_ago, utc=_utc)


def render(request: Request, name: str, ctx: AccessContext | None, **data) -> HTMLResponse:
    flash = request.session.pop("flash", None)
    shell = {"pending_approvals": getattr(request.state, "pending_approvals", 0),
             "live_writes": getattr(request.state, "live_writes", []), "path": request.url.path,
             **_working_customer(request, data.get("customer"))}
    return templates.TemplateResponse(request, name, {"ctx": ctx, "csrf": csrf_token(request), "flash": flash,
                                                      "shell": shell, **data})


def _working_customer(request: Request, customer: Customer | None) -> dict:
    """The customer the menu works on: the page's own, else the last one opened (kept in the session, so switching
    is rare and the menu always knows where Hosts or Alerts go). Only customers the user can still see count."""
    allowed = dict(getattr(request.state, "customers", []))
    recent = [c for c in request.session.get("recent_customers", []) if c in allowed]
    if customer is not None and str(customer.id) in allowed:
        recent = [str(customer.id)] + [c for c in recent if c != str(customer.id)]
        request.session["recent_customers"] = recent[:5]
    current = recent[0] if recent else None
    return {"customers": [{"id": i, "name": n} for i, n in allowed.items()],
            "current": {"id": current, "name": allowed[current]} if current else None,
            "recent": [{"id": c, "name": allowed[c]} for c in recent[1:5]]}


def back(request: Request, url: str, message: str | None = None, kind: str = "ok") -> RedirectResponse:
    if message:
        request.session["flash"] = {"kind": kind, "text": message}
    return RedirectResponse(url, status_code=303)


def _safe_next(target: str | None) -> str:
    parts = urlsplit(target or "/")
    return target if target and not parts.scheme and not parts.netloc and target.startswith("/") else "/"


def _lines(text: str | None) -> list[str]:
    return [x.strip() for x in (text or "").replace(",", "\n").splitlines() if x.strip()]


# --- sign in / out ------------------------------------------------------------------------------------------------


@router.get("/login", response_class=HTMLResponse)
async def login_form(request: Request, next: str = "/"):
    return render(request, "login.html", None, next=_safe_next(next))


@router.post("/login", dependencies=[Depends(check_csrf)])
async def login(request: Request, email: str = Form(...), password: str = Form(...), next: str = Form("/")):
    async with user_session(request) as s:
        user = await authenticate(s, email, password)
    if user is None:
        return back(request, f"/login?next={quote(_safe_next(next))}", "Wrong email or password.", "error")
    sign_in(request, user)
    return RedirectResponse(_safe_next(next), status_code=303)


@router.post("/logout", dependencies=[Depends(check_csrf)])
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# --- home: my customers ----------------------------------------------------------------------------------------------


async def tenant_choices(session, request: Request, wanted: str | None,
                            include_empty: bool = False) -> tuple[list[dict], dict | None]:
    """Tenants this user can see (Sekoia: a workspace, i.e. a parent community "<MSSP> - Workspace" with its
    customer communities; or a connection whose customers have no parent). Selected: query > remembered >
    first. Partner users see only tenants holding their customers (row-level security on customers)."""
    rows = (await session.execute(select(Customer.tenant_id, Customer.parent_external_id, Customer.attributes))).all()
    tenants = {t.id: t for t in (await session.scalars(select(Tenant))).all()}
    found: dict[tuple, dict] = {}
    for tenant_id, parent, attrs in rows:
        t = tenants[tenant_id]
        key = (tenant_id, parent or "")
        w = found.setdefault(key, {"id": f"{tenant_id}:{parent or ''}", "tenant": t, "parent": parent or None,
                                   "customers": 0, "siem_type": t.siem_type,
                                   "name": (attrs or {}).get("parent_name") or (
                                       f"Tenant {parent[:8]}" if parent else t.name)})
        w["customers"] += 1
        if (attrs or {}).get("parent_name"):
            w["name"] = attrs["parent_name"]
    if include_empty:                                    # SOC: connections with no customers yet still show up
        for t in tenants.values():
            if not any(k[0] == t.id for k in found):
                found[(t.id, "")] = {"id": f"{t.id}:", "tenant": t, "parent": None, "customers": 0,
                                     "siem_type": t.siem_type, "name": t.name}
    choices = sorted(found.values(), key=lambda w: (w["siem_type"] == "fake", w["name"].lower()))
    wanted = wanted or request.session.get("tenant")
    chosen = next((c for c in choices if c["id"] == wanted), None) or (choices[0] if choices else None)
    if chosen:
        request.session["tenant"] = chosen["id"]
    return choices, chosen


def tenant_filter(chosen: dict):
    cond = Customer.tenant_id == chosen["tenant"].id
    return cond & (Customer.parent_external_id == chosen["parent"] if chosen["parent"]
                   else Customer.parent_external_id.is_(None))


@router.get("/", response_class=HTMLResponse)
async def home(request: Request, tenant_choice: str | None = Query(None, alias="tenant"),
               ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        choices, chosen = await tenant_choices(s, request, tenant_choice, include_empty=ctx.is_soc)
        rows = []
        if chosen:
            rows = (await s.execute(select(Customer, Partner).outerjoin(Partner, Customer.partner_id == Partner.id)
                                    .where(tenant_filter(chosen)).order_by(Customer.name))).all()
        pending = await s.scalar(select(func.count()).select_from(ChangeRequest)
                                 .where(ChangeRequest.status == "pending"))
        cover = await overview.coverage(s, [sc.id for sc, _ in rows])
    stats = {"total": len(rows), "publishing": sum(1 for sc, _ in rows if sc.enabled),
             "collecting": sum(1 for sc, _ in rows if sc.collect_enabled),
             "partnered": sum(1 for _, p in rows if p)}
    known = sum(c["total"] for c in cover.values())
    stats["coverage"] = round(100 * sum(c["labelled"] for c in cover.values()) / known) if known else None
    return render(request, "home.html", ctx, choices=choices, chosen=chosen, rows=rows, stats=stats,
                  pending=pending, cover=cover)


# --- one customer: entities, rules, context --------------------------------------------------------------------------


async def _customer(s, customer_id: uuid.UUID) -> Customer:
    customer = await s.get(Customer, customer_id)
    if customer is None:
        raise svc.NotFound("customer not found")
    return customer


async def _alert_connector(request: Request, s, customer: Customer):
    tenant = await s.get(Tenant, customer.tenant_id)
    connector = connector_for(tenant, request.app.state.box)
    return connector if Capability.ALERTS in connector.capabilities() else None


async def _alerts(request: Request, s, customer: Customer) -> tuple[list[dict], str | None]:
    """READ: the customer's recent SIEM alerts (last 7 days)."""
    connector = await _alert_connector(request, s, customer)
    if connector is None:
        return [], "This tenant does not offer alerts."
    try:
        return await asyncio.to_thread(connector.list_alerts, connector_customer(customer), 7, 100), None
    except Exception as exc:  # noqa: BLE001 - shown on the page; the SIEM may be unreachable
        return [], f"Could not read alerts: {str(exc)[:200]}"


@router.get("/customers/{customer_id}/alerts/{alert_id}", response_class=HTMLResponse)
async def alert_page(request: Request, customer_id: uuid.UUID, alert_id: str, ctx: AccessContext = Depends(ui_context)):
    """READ: one alert's hosts / accounts / processes judged against business context at the alert's time."""
    async with session_for(engine_of(request), ctx) as s:
        customer = await _customer(s, customer_id)
        connector = await _alert_connector(request, s, customer)
    if connector is None:
        raise svc.NotFound("this tenant does not offer alerts")
    async with session_for(engine_of(request), ctx) as s:           # collected: its stored assets, no SIEM search
        subjects = await alert_links.stored_subjects(s, customer_id, alert_id)
    if subjects is None:                                            # not collected yet: ask the SIEM
        subjects = await asyncio.to_thread(connector.alert_subjects, connector_customer(customer), alert_id)
    async with session_for(engine_of(request), ctx) as s:
        judged = await alert_view.alert_context(s, customer_id, subjects)
    return render(request, "alert.html", ctx, customer=customer, a=judged, lean_text=alert_view.LEAN_TEXT)


@router.get("/customers/{customer_id}", response_class=HTMLResponse)
async def customer_page(request: Request, customer_id: uuid.UUID, tab: str = "overview", q: str = "", group: str = "",
                        view: str = "", ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        customer = await _customer(s, customer_id)
        data: dict = {"customer": customer, "tab": tab, "q": q, "can_edit": ctx.role in ("editor", "admin",
                                                                                 "partner_editor", "partner_admin")}
        if tab == "overview":
            data["overview"] = await overview.customer_overview(s, customer_id)
            if ctx.is_soc:
                jobs = (await overview.pipeline(s, [customer_id])).get(customer_id, {})
                data["pipeline"] = {k: overview.job_state(jobs.get(k)) for k in ("collect", "directory", "publish")}
        elif tab in ENTITY_MODELS:
            rows = await svc.list_entities(s, customer_id, tab, q=q, limit=1000)
            ids = [r.entity.id for r in rows]
            data["observed"] = await machine.list_overview(s, tab, ids, customer_id)
            people = tab in ("host", "identity")
            data["groups"] = await posture.group_counts(s, ids) if people else {}
            split = views.list_views(tab, rows, data["observed"], await posture.unexplained_counts(s, ids) if people
                                     else {})
            data["view"] = view if view in split["rows"] else split["default"]
            data["views"] = [(k, t, len(split["rows"][k])) for k, t in views.LIST_VIEWS if k in split["rows"]]
            data["why"], data["total"] = split["why"], len(rows)
            data["entities"] = split["rows"][data["view"]][:200]
        elif tab == "rules":
            data["rules"] = await svc.list_rules(s, customer_id)
            data["names"] = await _names(s, data["rules"])
        elif tab == "context":
            data["items"] = await svc.list_context(s, customer_id)
        elif tab == "posture":
            data["changes"] = await posture.customer_changes(s, customer_id, days=30)
        elif tab == "alerts":
            data["alerts"], data["alerts_note"] = await _alerts(request, s, customer)
        elif tab == "groups":
            data["group"] = group
            if group:
                data["members"] = await posture.group_members(s, customer_id, group)
            else:
                data["groups"] = [g for g in await posture.customer_groups(s, customer_id)
                                  if not q or q.lower() in g["name"].lower()]
        else:
            raise svc.NotFound("unknown tab")
    return render(request, "customer.html", ctx, **data)


async def _names(s, rules) -> dict[str, str]:
    """Display names for rules that point at specific entities (stored by id)."""
    out: dict[str, str] = {}
    for r in rules:
        for kind, value in ((r.who_kind, r.who_value), (r.target_kind, r.target_value)):
            model = ENTITY_MODELS.get(kind)
            if model is not None and value not in out:
                entity = await s.get(model, uuid.UUID(value))
                out[value] = entity.display_name if entity else value
    return out


@router.post("/customers/{customer_id}/entities", dependencies=[Depends(check_csrf)])
async def add_entity(request: Request, customer_id: uuid.UUID, entity_type: str = Form(...), value: str = Form(...),
                     display_name: str = Form(""), extra_values: str = Form(""),
                     ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        res = await svc.add_entity(s, ctx, customer_id, entity_type, value, display_name=display_name,
                                   extra_values=_lines(extra_values))
    msg = ("Added." if res.created else "Already known: aliases updated.") + (
        f" Not linked (belong to another entity): {', '.join(res.conflicts)}" if res.conflicts else "")
    return back(request, f"/entities/{entity_type}/{res.entity.id}", msg, "warn" if res.conflicts else "ok")


@router.post("/customers/{customer_id}/rules", dependencies=[Depends(check_csrf)])
async def create_rule(request: Request, customer_id: uuid.UUID, who_kind: str = Form(...), who_value: str = Form(...),
                      target_kind: str = Form(...), target_value: str = Form(...), reason: str = Form(""),
                      how: list[str] = Form([]), valid_from: str = Form(""), valid_until: str = Form(""),
                      ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        await svc.create_rule(s, ctx, customer_id, who_kind=who_kind, who_value=who_value, target_kind=target_kind,
                              target_value=target_value, reason=reason, how=how, valid_from=valid_from or None,
                              valid_until=valid_until or None)
    return back(request, f"/customers/{customer_id}?tab=rules", "Rule added.")


@router.post("/rules/{rule_id}/delete", dependencies=[Depends(check_csrf)])
async def delete_rule(request: Request, rule_id: uuid.UUID, reason: str = Form(""),
                      ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        rule = await svc.get_rule(s, rule_id)
        req = await svc.delete_rule(s, ctx, rule_id, reason=reason or None)
    return back(request, f"/customers/{rule.customer_id}?tab=rules",
                "Deletion sent to the SOC for approval." if req else "Rule deleted.")


@router.post("/customers/{customer_id}/context", dependencies=[Depends(check_csrf)])
async def create_context(request: Request, customer_id: uuid.UUID, kind: str = Form(...), title: str = Form(...),
                         body: str = Form(""), valid_from: str = Form(""), valid_until: str = Form(""),
                         hosts: str = Form(""), identities: str = Form(""), countries: str = Form(""),
                         case_id: str = Form(""), ctx: AccessContext = Depends(ui_context)):
    entities = [{"type": "host", "value": x} for x in _lines(hosts)] + [
        {"type": "identity", "value": x} for x in _lines(identities)]
    async with session_for(engine_of(request), ctx) as s:
        await svc.create_context(s, ctx, customer_id, kind=kind, title=title, body=body, valid_from=valid_from or None,
                                 valid_until=valid_until or None, entities=entities, countries=_lines(countries),
                                 case_id=case_id)
    return back(request, f"/customers/{customer_id}?tab=context", "Context added.")


@router.post("/context/{item_id}/close", dependencies=[Depends(check_csrf)])
async def close_context(request: Request, item_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        item = await svc.close_context(s, ctx, item_id)
    return back(request, f"/customers/{item.customer_id}?tab=context", "Closed.")


# --- one entity ---------------------------------------------------------------------------------------------------


@router.get("/entities/{entity_type}/{entity_id}", response_class=HTMLResponse)
async def entity_page(request: Request, entity_type: str, entity_id: uuid.UUID, window: int = 30,
                      ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        entity = await svc.get_entity(s, entity_type, entity_id)
        customer = await _customer(s, entity.customer_id)
        label = await svc.label_for(s, entity_type, entity_id)
        data = {"entity_type": entity_type, "entity": entity, "customer": customer, "label": label,
                "row": svc.EntityRow(entity_type, entity, label),
                "aliases": await aliases_of(s, entity_type, entity_id),
                "requests": await svc.requests_for(s, entity_id), "fields": v.LABEL_FIELDS[entity_type],
                "can_edit": ctx.role in ("editor", "admin", "partner_editor", "partner_admin")}
        if entity_type == "host":
            data["observed"] = await machine.host_context(s, entity_id, window)
            data["blast"] = await machine.blast_from_host(s, entity_id, max(window, 90))
            data["posture"] = await posture.entity_posture(s, entity_id)
        elif entity_type == "identity":
            data["observed"] = await machine.identity_context(s, entity_id, window)
            data["blast"] = await machine.blast_from_identity(s, entity_id, max(window, 90))
            data["posture"] = await posture.entity_posture(s, entity_id)
        data["context"] = [i for i in await svc.list_context(s, customer.id)
                           if svc.context_state(i) == "active"
                           and any(str(e.get("id")) == str(entity_id) for e in i.entities or [])]
    data["window"] = window
    data["ledger"] = views.entity_ledger(entity_type, data["row"].criticality, label, data.get("observed"),
                                         data.get("posture"))
    data["score"] = views.ledger_score(data["ledger"])
    data["timeline"] = views.entity_timeline(data["requests"], data.get("posture"), data.get("observed"))
    blast = data.get("blast") or {}
    data["reach"] = views.reach_buckets(blast.get("hosts") or blast.get("reachable_hosts") or [])
    observed = data.get("observed") or {}
    data["access"] = views.gaps_first(observed.get("accounts" if entity_type == "host" else "hosts") or [])
    data["brief"] = views.entity_brief(
        entity_type, label=label, ledger=data["ledger"], observed=data.get("observed"), posture=data.get("posture"),
        reach=data["reach"], context=data["context"], window=window,
        pending=sum(1 for r in data["requests"] if r.status == "pending"))
    return render(request, "entity.html", ctx, **data)


@router.post("/entities/{entity_type}/{entity_id}/labels", dependencies=[Depends(check_csrf)])
async def save_labels(request: Request, entity_type: str, entity_id: uuid.UUID,
                      ctx: AccessContext = Depends(ui_context)):
    form = await request.form()
    if entity_type not in v.LABEL_FIELDS:
        raise svc.NotFound("unknown entity type")
    changes = {}
    for f in v.LABEL_FIELDS[entity_type]:
        changes[f] = form.getlist(f) if f == "sensitivity" else (str(form.get(f, "")).strip() or None)
    async with session_for(engine_of(request), ctx) as s:
        res = await svc.set_labels(s, ctx, entity_type, entity_id, changes, reason=str(form.get("reason", "")) or None)
    if res.pending:
        msg, kind = f"Saved. {', '.join(res.pending.payload)} needs SOC approval before it takes effect.", "warn"
    else:
        msg, kind = "Saved.", "ok"
    return back(request, f"/entities/{entity_type}/{entity_id}", msg, kind)


# --- approvals ----------------------------------------------------------------------------------------------------


@router.get("/approvals", response_class=HTMLResponse)
async def approvals_page(request: Request, ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        reqs = await svc.pending_requests(s)
        names, customers = {}, {}
        for r in reqs:
            if r.target_type in ENTITY_MODELS:
                e = await s.get(ENTITY_MODELS[r.target_type], r.target_id)
                names[r.id] = e.display_name if e else str(r.target_id)
            else:
                rule = await s.get(svc.AccessRule, r.target_id)
                names[r.id] = rule.reason if rule else str(r.target_id)
            customers[r.customer_id] = customers.get(r.customer_id) or (await _customer(s, r.customer_id)).name
    return render(request, "approvals.html", ctx, reqs=reqs, names=names, customers=customers,
                  can_decide=ctx.is_soc and ctx.role in ("editor", "admin"))


@router.post("/approvals/{request_id}", dependencies=[Depends(check_csrf)])
async def decide(request: Request, request_id: uuid.UUID, decision: str = Form(...), note: str = Form(""),
                 ctx: AccessContext = Depends(ui_context)):
    async with session_for(engine_of(request), ctx) as s:
        await svc.decide(s, ctx, request_id, approve=decision == "approve", note=note or None)
    return back(request, "/approvals", "Approved and applied." if decision == "approve" else "Rejected.")


# --- my API tokens ------------------------------------------------------------------------------------------------


@router.get("/tokens", response_class=HTMLResponse)
async def tokens_page(request: Request, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        rows = await tokens.list_tokens(s, ctx)
    new_token = request.session.pop("new_token", None)
    return render(request, "tokens.html", ctx, rows=rows, new_token=new_token)


@router.post("/tokens", dependencies=[Depends(check_csrf)])
async def create_token(request: Request, name: str = Form(...), ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        _, token = await tokens.create_token(s, ctx, name)
    request.session["new_token"] = token          # shown once on the next page, then dropped
    return RedirectResponse("/tokens", status_code=303)


@router.post("/tokens/{token_id}/revoke", dependencies=[Depends(check_csrf)])
async def revoke_token(request: Request, token_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        await tokens.revoke_token(s, ctx, token_id)
    return back(request, "/tokens", "Token revoked.")


# --- administration -----------------------------------------------------------------------------------------------


@router.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request, siem_type: str = "", tenant_choice: str | None = Query(None, alias="tenant"),
                     ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        users = await admin.list_users(s, ctx)
        partners = await admin.list_partners(s, ctx)
        tenants, customers, choices, chosen, jobs, pipeline, health = [], [], [], None, [], {}, {}
        if ctx.is_soc:
            tenants = await admin.list_tenants(s, ctx)
            choices, chosen = await tenant_choices(s, request, tenant_choice, include_empty=True)
            if chosen:
                customers = (await s.scalars(select(Customer).where(tenant_filter(chosen))
                                          .order_by(Customer.name))).all()
                names = {c.id: c.name for c in customers}
                jobs = [(j, names[j.customer_id]) for j in (await s.scalars(
                    select(ScheduledJob).where(ScheduledJob.customer_id.in_(list(names)))
                    .order_by(ScheduledJob.next_run_at))).all()]
                by_customer: dict = {}
                for j, _ in jobs:
                    by_customer.setdefault(j.customer_id, {}).setdefault(j.kind, j)
                pipeline = {c.id: {k: overview.job_state(by_customer.get(c.id, {}).get(k)) for k in
                                   ("collect", "directory", "publish")} for c in customers}
                health = {"failing": sum(1 for p in pipeline.values() if any(x[0] == "fail" for x in p.values())),
                          "running": sum(1 for p in pipeline.values() if any(x[0] == "run" for x in p.values()))}
    order = {"sekoia": 0, "elastic": 1}
    connectors = sorted(available(), key=lambda c: order.get(c, 9))
    schemas = {c: connector_class(c).settings_schema() for c in connectors}

    return render(request, "admin.html", ctx, users=users, partners=partners, tenants=tenants, customers=customers,
                  choices=choices, chosen=chosen, jobs=jobs, now=datetime.now(UTC), pipeline=pipeline, health=health,
                  connectors=connectors, siem_type=siem_type, schemas=schemas,
                  partner_names={p.id: p.name for p in partners})


async def _customers_of(request: Request, tenant_id) -> list[Customer]:
    async with system_session(request) as s:
        return list((await s.scalars(select(Customer).where(Customer.tenant_id == tenant_id))).all())


@router.post("/admin/tenants", dependencies=[Depends(check_csrf)])
async def create_tenant(request: Request, ctx: AccessContext = Depends(ui_context)):
    form = await request.form()
    siem_type = str(form.get("siem_type", ""))
    schema = connector_class(siem_type).settings_schema()
    settings = {}
    for f in schema:
        raw = form.get(f.name)
        if f.kind == "bool":
            settings[f.name] = raw == "on"
        elif raw not in (None, ""):
            settings[f.name] = str(raw).strip()
    async with system_session(request) as s:
        tenant, synced = await admin.create_tenant(s, request.app.state.box, ctx, name=str(form.get("name", "")),
                                                   siem_type=siem_type, settings=settings)
    parents = {sc.parent_external_id for sc in await _customers_of(request, tenant.id)}
    parent = next(iter(parents)) if len(parents) == 1 else None
    request.session["tenant"] = f"{tenant.id}:{parent or ''}"      # open on the new tenant
    found = len(synced.created) + len(synced.updated) + synced.unchanged
    return back(request, "/admin#customers", f"Connected to {tenant.name}: {found} customer(s) found and listed below. "
                                          "Platform writes and sending are off.")


@router.post("/admin/tenants/{tenant_id}/sync", dependencies=[Depends(check_csrf)])
async def sync_tenant(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        res = await admin.sync_customers(s, request.app.state.box, ctx, tenant_id)
    return back(request, "/admin", f"Customers synced: {len(res.created)} new, {len(res.updated)} updated, "
                                   f"{res.unchanged} unchanged, {len(res.missing)} no longer reported.")


@router.post("/admin/partners", dependencies=[Depends(check_csrf)])
async def create_partner(request: Request, name: str = Form(...), ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        await admin.create_partner(s, ctx, name)
    return back(request, "/admin", "Partner added.")


@router.post("/admin/customers/{customer_id}", dependencies=[Depends(check_csrf)])
async def update_customer(request: Request, customer_id: uuid.UUID, partner_id: str = Form("keep"),
                       enabled: str = Form(""), collect_enabled: str = Form(""),
                       ctx: AccessContext = Depends(ui_context)):
    pid: uuid.UUID | None | str = "keep" if partner_id == "keep" else (uuid.UUID(partner_id) if partner_id else None)
    async with system_session(request) as s:
        await admin.update_customer(s, ctx, customer_id, partner_id=pid,
                                 enabled=None if enabled == "" else enabled == "true",
                                 collect_enabled=None if collect_enabled == "" else collect_enabled == "true")
    return back(request, "/admin#customers", "Customer updated.")


@router.post("/admin/customers/{customer_id}/recollect", dependencies=[Depends(check_csrf)])
async def recollect_customer(request: Request, customer_id: uuid.UUID, days: float = Form(7),
                          ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        await recollect.recollect(s, ctx, customer_id, days)
    return back(request, "/admin#customers",
                f"Collected context cleared; it is being read again from {days:g} days back "
                                          "(the worker starts now).")


@router.post("/admin/jobs/{job_key}/run", dependencies=[Depends(check_csrf)])
async def run_job_now(request: Request, job_key: str, ctx: AccessContext = Depends(ui_context)):
    """Run a scheduled job now (the worker is woken by the database notification)."""
    ctx.require_soc_admin()
    found = await scheduler.run_now(engine_of(request), job_key)
    return back(request, "/admin#schedule", "Queued: the worker runs it now." if found else "Job not found.")


@router.post("/admin/users", dependencies=[Depends(check_csrf)])
async def create_user(request: Request, email: str = Form(...), password: str = Form(...), role: str = Form(...),
                      partner_id: str = Form(""), display_name: str = Form(""),
                      ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        await admin.add_user(s, ctx, email=email, password=password, role=role,
                             partner_id=uuid.UUID(partner_id) if partner_id else None,
                             display_name=display_name or None)
    return back(request, "/admin#users", "User added.")


@router.post("/admin/tenants/{tenant_id}/switches", dependencies=[Depends(check_csrf)])
async def tenant_switches(request: Request, tenant_id: uuid.UUID, allow_writes: str = Form(""),
                          send_enabled: str = Form(""), ctx: AccessContext = Depends(ui_context)):
    def flag(value: str) -> bool | None:
        return None if value == "" else value == "true"

    async with system_session(request) as s:
        t = await publish.set_tenant_switches(s, ctx, tenant_id, allow_writes=flag(allow_writes),
                                              send_enabled=flag(send_enabled))
    return back(request, "/admin#tenants", f"{t.name}: platform writes {'on' if t.allow_writes else 'off'}, "
                                           f"sending {'on' if t.send_enabled else 'off'}.")


@router.get("/admin/publish/{customer_id}", response_class=HTMLResponse)
async def publish_page(request: Request, customer_id: uuid.UUID, preview: bool = False, evidence: bool = False,
                       ctx: AccessContext = Depends(ui_context)):
    ctx.require_soc_admin()
    async with system_session(request) as s:
        data = await publish.status(s, customer_id)
        events = await publish.preview(s, ctx, customer_id, limit=20) if preview else None
    async with system_session(request) as s:
        data["sources"] = await posture.customer_sources(s, customer_id)
        data["readiness"] = await agents.readiness(s, customer_id)
    if evidence:                                              # a read: the AI agent's verdicts in the SIEM
        async with system_session(request) as s:
            data["evidence"] = await agents.evidence(s, request.app.state.box, ctx, customer_id, 7)
    plan = request.session.pop("plan", None)
    return render(request, "publish.html", ctx, **data, events=events, plan=plan,
                  membership_options=sources.MEMBERSHIP_ALERTS,
                  pretty=lambda e: json.dumps(e, indent=2, default=str))


@router.post("/admin/publish/{customer_id}/plan", dependencies=[Depends(check_csrf)])
async def publish_plan(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        plan = await publish.plan_destination(s, request.app.state.box, ctx, customer_id)
    request.session["plan"] = {"exists": plan.exists, "to_create": plan.to_create, "notes": plan.notes}
    return RedirectResponse(f"/admin/publish/{customer_id}", status_code=303)


@router.post("/admin/publish/{customer_id}/provision", dependencies=[Depends(check_csrf)])
async def publish_provision(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        ref = await publish.provision(s, request.app.state.box, ctx, customer_id)
    return back(request, f"/admin/publish/{customer_id}", f"Destination ready: {ref}")


@router.post("/admin/publish/{customer_id}/snapshot", dependencies=[Depends(check_csrf)])
async def publish_snapshot(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        sid = await publish.request_snapshot(s, ctx, customer_id)
    return back(request, f"/admin/publish/{customer_id}", f"Full send {sid} queued; the worker delivers it shortly.")


@router.post("/admin/publish/{customer_id}/sources", dependencies=[Depends(check_csrf)])
async def add_source(request: Request, customer_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    form = await request.form()
    kind = str(form.get("kind", ""))
    keys = {"bloodhound_ce": ("url", "token_id", "token_key", "stale_days", "verify_tls", "membership_alerts")}.get(
        kind, ())
    settings = {k: str(form.get(k, "")).strip() for k in keys if str(form.get(k, "")).strip()}
    async with system_session(request) as s:
        await sources.add_source(s, request.app.state.box, ctx, customer_id, kind=kind, name=str(form.get("name", "")),
                                 settings=settings)
    return back(request, f"/admin/publish/{customer_id}#sources",
                "Source added (credentials encrypted). Its first pull starts now; "
                                                                  "it then runs every context interval.")


@router.post("/admin/sources/{source_id}/run", dependencies=[Depends(check_csrf)])
async def run_source(request: Request, source_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    ctx.require_soc_admin()
    async with system_session(request) as s:
        row = await s.get(CustomerSource, source_id)
        if row is None:
            raise svc.NotFound("source not found")
        customer_id = row.customer_id
    res = await sources.run_source(engine_of(request), request.app.state.box, source_id)
    if res.error:
        return back(request, f"/admin/publish/{customer_id}#sources", f"Pull failed: {res.error}", "error")
    first = " (first pull: baseline, no changes reported)" if res.stats.get("baseline") else ""
    return back(request, f"/admin/publish/{customer_id}#sources", f"Pulled: {res.changes} posture change(s){first}.")


@router.post("/admin/sources/{source_id}/enabled", dependencies=[Depends(check_csrf)])
async def source_enabled(request: Request, source_id: uuid.UUID, enabled: str = Form(...),
                         ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        row = await sources.set_source_enabled(s, ctx, source_id, enabled == "true")
    return back(request, f"/admin/publish/{row.customer_id}#sources", "Source updated.")


@router.post("/admin/sources/{source_id}/membership-alerts", dependencies=[Depends(check_csrf)])
async def source_membership_alerts(request: Request, source_id: uuid.UUID, membership_alerts: str = Form(...),
                                   ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        row = await sources.set_membership_alerts(s, ctx, source_id, membership_alerts)
    return back(request, f"/admin/publish/{row.customer_id}#sources",
                f"Group membership alerts: {sources.MEMBERSHIP_ALERTS[membership_alerts]}. Applies to changes "
                "detected from now on.")


@router.get("/admin/tenants/{tenant_id}/rules", response_class=HTMLResponse)
async def rules_page(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        data = await detection.render(s, request.app.state.box, ctx, tenant_id)
    return render(request, "rules.html", ctx, **data, states=detection.starter_states(data["tenant"]),
                  pretty=lambda e: json.dumps(e, indent=2, default=str))


@router.post("/admin/tenants/{tenant_id}/rules/toggle", dependencies=[Depends(check_csrf)])
async def rules_toggle(request: Request, tenant_id: uuid.UUID, name: str = Form(...), on: str = Form(...),
                       ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        msg = await detection.set_starter_rule(s, request.app.state.box, ctx, tenant_id, name, on == "true")
    return back(request, f"/admin/tenants/{tenant_id}/rules", f"{name}: {'on' if on == 'true' else 'off'}. {msg}")


@router.post("/admin/tenants/{tenant_id}/rules/sync", dependencies=[Depends(check_csrf)])
async def rules_sync(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        msg = await detection.apply_saved(s, request.app.state.box, ctx, tenant_id)
    return back(request, f"/admin/tenants/{tenant_id}/rules", msg)


@router.post("/admin/tenants/{tenant_id}/rules/apply", dependencies=[Depends(check_csrf)])
async def rules_apply(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        done = await detection.apply(s, request.app.state.box, ctx, tenant_id)
    return back(request, f"/admin/tenants/{tenant_id}/rules", f"Applied {len(done)} rule(s) in the SIEM.")


@router.get("/admin/tenants/{tenant_id}/agents", response_class=HTMLResponse)
async def agents_page(request: Request, tenant_id: uuid.UUID, load_rules: bool = False,
                      ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        data = await agents.render(s, request.app.state.box, ctx, tenant_id)
        data["rules"] = await agents.list_rules(s, request.app.state.box, ctx, tenant_id) if load_rules else None
    return render(request, "agents.html", ctx, **data, runbook_on=agents.runbook_states(data["tenant"]))


@router.post("/admin/tenants/{tenant_id}/agents/runbooks/toggle", dependencies=[Depends(check_csrf)])
async def runbook_toggle(request: Request, tenant_id: uuid.UUID, rule: str = Form(...), on: str = Form(...),
                         ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        msg = await agents.set_runbook(s, request.app.state.box, ctx, tenant_id, rule, on == "true")
    return back(request, f"/admin/tenants/{tenant_id}/agents?load_rules=1#runbooks", msg)


@router.post("/admin/tenants/{tenant_id}/agents/runbooks/sync", dependencies=[Depends(check_csrf)])
async def runbook_sync(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        msg = await agents.apply_saved_runbooks(s, request.app.state.box, ctx, tenant_id)
    return back(request, f"/admin/tenants/{tenant_id}/agents?load_rules=1#runbooks", msg)


@router.post("/admin/tenants/{tenant_id}/agents/apply", dependencies=[Depends(check_csrf)])
async def agents_apply(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        result = await agents.apply_guidance(s, request.app.state.box, ctx, tenant_id)
    return back(request, f"/admin/tenants/{tenant_id}/agents", f"Agent guidance {result} in the SIEM.")


@router.post("/admin/tenants/{tenant_id}/agents/runbooks", dependencies=[Depends(check_csrf)])
async def agents_runbooks(request: Request, tenant_id: uuid.UUID, ctx: AccessContext = Depends(ui_context)):
    form = await request.form()
    rules = [str(x) for x in form.getlist("rule")]
    if not rules:
        raise ValueError("choose at least one rule")
    async with system_session(request) as s:
        res = await agents.apply_runbooks(s, request.app.state.box, ctx, tenant_id, rules,
                                          remove=form.get("remove") == "true")
    changed = sum(1 for r in res if r["changed"])
    return back(request, f"/admin/tenants/{tenant_id}/agents?load_rules=1",
                f"{changed} runbook(s) changed, {len(res) - changed} already up to date.")


MAX_IMPORT_BYTES = 20 * 1024 * 1024


@router.post("/admin/import", response_class=HTMLResponse, dependencies=[Depends(check_csrf)])
async def import_upload(request: Request, ctx: AccessContext = Depends(ui_context)):
    """Dry run unless 'apply' is ticked. Renders the report directly."""
    from masterblaster.business.context_import import import_context

    ctx.require_soc_admin()
    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        raise ValueError("choose the CSV file to import")
    data = await upload.read(MAX_IMPORT_BYTES + 1)
    if len(data) > MAX_IMPORT_BYTES:
        raise ValueError("file is larger than 20 MB")
    mapping = {}
    for line in str(form.get("mapping", "")).splitlines():
        if "=" in line:
            client, _, external = line.partition("=")
            mapping[client.strip()] = external.strip()
    apply = form.get("apply") == "on"
    report = await import_context(engine_of(request), ctx.actor, str(form.get("tenant", "")), data, mapping=mapping,
                                  apply=apply)
    return render(request, "import_report.html", ctx, report=report, filename=getattr(upload, "filename", ""))


@router.post("/admin/users/{user_id}", dependencies=[Depends(check_csrf)])
async def update_user(request: Request, user_id: uuid.UUID, active: str = Form(...),
                      ctx: AccessContext = Depends(ui_context)):
    async with system_session(request) as s:
        await admin.set_user_active(s, ctx, user_id, active == "true")
    return back(request, "/admin#users", "User updated.")
