"""Who is calling: session cookie (web UI) or bearer token (REST API). Plus CSRF for UI forms.

Request handlers never open database sessions themselves: they get an ``AccessContext`` from here and pass it to
``core.access.session_for`` (row-level security follows the user), or to ``system_session`` for administration
objects that are not customer rows (the admin functions check authorisation in code first).
"""
from __future__ import annotations

import hashlib
import secrets
import uuid

from fastapi import HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncEngine

from masterblaster.core.access import AccessContext, AccessDenied, context_for
from masterblaster.core.db import scoped_session
from masterblaster.core.models import AppUser
from masterblaster.core.tokens import user_for_token


class LoginRequired(Exception):
    pass


def engine_of(request: Request) -> AsyncEngine:
    return request.app.state.engine


def system_session(request: Request):
    return scoped_session(engine_of(request), all_customers=True)


def user_session(request: Request):
    """Reads app_user / api_token only (no row-level security on them); sees no scoped rows at all."""
    return scoped_session(engine_of(request), customer_ids=[])


async def api_context(request: Request) -> AccessContext:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(401, "bearer token required", headers={"WWW-Authenticate": "Bearer"})
    async with user_session(request) as s:
        user = await user_for_token(s, token.strip())
    if user is None:
        raise HTTPException(401, "invalid or revoked token", headers={"WWW-Authenticate": "Bearer"})
    return await context_for(engine_of(request), user)


async def ui_context(request: Request) -> AccessContext:
    raw = request.session.get("uid")
    if not raw:
        raise LoginRequired
    async with user_session(request) as s:
        user = await s.get(AppUser, uuid.UUID(raw))
    if user is None or not user.is_active or request.session.get("ver") != _session_version(user):
        request.session.clear()
        raise LoginRequired
    try:
        ctx = await context_for(engine_of(request), user)
    except AccessDenied:
        request.session.clear()
        raise LoginRequired from None
    await _shell_state(request, ctx)
    return ctx


async def _shell_state(request: Request, ctx: AccessContext) -> None:
    """What every page's frame shows: the customers the user can switch to, approvals waiting (the user's own
    customers) and, for the SOC, the tenants that currently allow platform writes (a persistent
    banner, so a live write is never a surprise)."""
    from sqlalchemy import func, select

    from masterblaster.business.models import ChangeRequest
    from masterblaster.core.access import session_for
    from masterblaster.core.models import Customer, Tenant

    async with session_for(engine_of(request), ctx) as s:
        request.state.pending_approvals = await s.scalar(
            select(func.count()).select_from(ChangeRequest).where(ChangeRequest.status == "pending")) or 0
        request.state.customers = [(str(i), n) for i, n in (await s.execute(
            select(Customer.id, Customer.name).order_by(Customer.name))).all()]
    request.state.live_writes = []
    if ctx.is_soc:
        async with system_session(request) as s:
            request.state.live_writes = [{"name": n, "sending": snd} for n, snd in (await s.execute(
                select(Tenant.name, Tenant.send_enabled).where(Tenant.allow_writes.is_(True))
                .order_by(Tenant.name))).all()]


def _session_version(user: AppUser) -> str:
    """Changes when the password or role changes, which signs out existing browser sessions."""
    material = "|".join(str(x) for x in (user.password_hash, user.soc_role, user.partner_role, user.partner_id))
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def sign_in(request: Request, user: AppUser) -> None:
    request.session.clear()
    request.session.update({"uid": str(user.id), "ver": _session_version(user), "csrf": secrets.token_urlsafe(24)})


def csrf_token(request: Request) -> str:
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(24)
    return request.session["csrf"]


async def check_csrf(request: Request) -> None:
    form = await request.form()            # cached by Starlette; endpoints can still read it
    sent, expected = str(form.get("csrf", "")), request.session.get("csrf", "")
    if not expected or not secrets.compare_digest(sent, expected):
        raise HTTPException(403, "form expired or invalid; reload the page and try again")
