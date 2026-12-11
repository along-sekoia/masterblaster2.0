"""Administration: SIEM tenants, MSP partners, customer assignment and users.

These objects are not customer rows, and their audit entries have no customer, so callers run these functions in an
all-customer (system) session. Authorisation is therefore checked HERE, in code, before anything is read or changed.
"""
from __future__ import annotations

import asyncio
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.connectors.registry import create

from . import tenancy
from .access import AccessContext, AccessDenied, create_user
from .audit import record
from .models import PARTNER_ROLES, SOC_ROLES, AppUser, Customer, Partner, Tenant
from .secrets import SecretBox


def _soc_admin(ctx: AccessContext) -> None:
    ctx.require_soc_admin()


def _user_admin(ctx: AccessContext) -> None:
    if not ((ctx.is_soc and ctx.role == "admin") or ctx.role == "partner_admin"):
        raise AccessDenied(f"{ctx.email} cannot manage users")


async def list_tenants(session: AsyncSession, ctx: AccessContext) -> list[Tenant]:
    _soc_admin(ctx)
    return list((await session.scalars(select(Tenant).order_by(Tenant.name))).all())


async def create_tenant(session: AsyncSession, box: SecretBox, ctx: AccessContext, *, name: str, siem_type: str,
                        settings: dict[str, Any], connector=None) -> tuple[Tenant, tenancy.SyncResult]:
    """Add a tenant from its endpoint and key: check them with a read (listing customers), remember what
    was discovered (Sekoia: the parent community), and sync the customers. Platform writes always start OFF."""
    _soc_admin(ctx)
    settings = {k: v for k, v in settings.items() if v not in (None, "")}
    probe = connector or create(siem_type, settings, allow_writes=False)
    try:
        customers = await asyncio.to_thread(probe.list_customers)
    except Exception as exc:  # noqa: BLE001 - shown to the admin; nothing is saved
        detail = f"{type(exc).__name__}: {str(exc)[:300]}"
        raise ValueError(f"Could not connect with this endpoint and key: {detail}") from None
    if siem_type == "sekoia" and not settings.get("parent_community"):
        parents = {sc.parent_external_id for sc in customers}
        if len(parents) == 1 and None not in parents:
            settings["parent_community"] = parents.pop()
    name = (name or "").strip() or _default_name(siem_type, settings)
    tenant = await tenancy.create_tenant(session, box, ctx.actor, name=name, siem_type=siem_type, settings=settings,
                                         allow_writes=False)
    result = await tenancy.sync_customers(session, box, ctx.actor, tenant, connector=probe)
    return tenant, result


def _default_name(siem_type: str, settings: dict[str, Any]) -> str:
    host = str(settings.get("api_url") or settings.get("url") or "").split("://", 1)[-1].split("/", 1)[0]
    return f"{siem_type.capitalize()} {host}".strip()


async def sync_customers(session: AsyncSession, box: SecretBox, ctx: AccessContext,
                      tenant_id: uuid.UUID) -> tenancy.SyncResult:
    """Reads the SIEM's customer directory (a read-only call) and upserts customers."""
    _soc_admin(ctx)
    tenant = await session.get(Tenant, tenant_id)
    if tenant is None:
        raise LookupError("tenant not found")
    return await tenancy.sync_customers(session, box, ctx.actor, tenant)


async def list_partners(session: AsyncSession, ctx: AccessContext) -> list[Partner]:
    stmt = select(Partner).order_by(Partner.name)
    if not ctx.is_soc:
        stmt = stmt.where(Partner.id == ctx.partner_id)
    return list((await session.scalars(stmt)).all())


async def create_partner(session: AsyncSession, ctx: AccessContext, name: str) -> Partner:
    _soc_admin(ctx)
    if not (name or "").strip():
        raise ValueError("partner name is required")
    return await tenancy.create_partner(session, ctx.actor, name)


async def update_customer(session: AsyncSession, ctx: AccessContext, customer_id: uuid.UUID, *,
                       partner_id: uuid.UUID | None | str = "keep", enabled: bool | None = None,
                       collect_enabled: bool | None = None) -> Customer:
    """``partner_id``: a partner id, ``None`` to unassign, or ``"keep"``."""
    _soc_admin(ctx)
    customer = await session.get(Customer, customer_id)
    if customer is None:
        raise LookupError("customer not found")
    if partner_id != "keep":
        partner = await session.get(Partner, partner_id) if partner_id else None
        if partner_id and partner is None:
            raise LookupError("partner not found")
        if customer.partner_id != (partner.id if partner else None):
            await tenancy.assign_customer(session, ctx.actor, customer, partner)
    if enabled is not None and enabled != customer.enabled:
        await tenancy.set_customer_enabled(session, ctx.actor, customer, enabled)
    if collect_enabled is not None and collect_enabled != customer.collect_enabled:
        record(session, ctx.actor, "set_collect_enabled", "customer", customer.id, customer_id=customer.id,
               before={"collect_enabled": customer.collect_enabled}, after={"collect_enabled": collect_enabled})
        customer.collect_enabled = collect_enabled
    return customer


async def list_users(session: AsyncSession, ctx: AccessContext) -> list[AppUser]:
    _user_admin(ctx)
    stmt = select(AppUser).order_by(func.lower(AppUser.email))
    if not ctx.is_soc:
        stmt = stmt.where(AppUser.partner_id == ctx.partner_id)
    return list((await session.scalars(stmt)).all())


async def add_user(session: AsyncSession, ctx: AccessContext, *, email: str, password: str, role: str,
                   partner_id: uuid.UUID | None = None, display_name: str | None = None) -> AppUser:
    """SOC admins create SOC or partner users; partner admins create users of their own partner only."""
    _user_admin(ctx)
    email = (email or "").strip()
    if "@" not in email:
        raise ValueError("a valid email is required")
    if await session.scalar(select(AppUser.id).where(func.lower(AppUser.email) == email.lower())):
        raise ValueError("a user with that email already exists")
    if not ctx.is_soc:
        partner_id = ctx.partner_id
    if role in SOC_ROLES:
        if partner_id or not ctx.is_soc:
            raise AccessDenied("only SOC admins create SOC users, without a partner")
        return await create_user(session, ctx, email=email, password=password, soc_role=role,
                                 display_name=display_name)
    if role not in PARTNER_ROLES:
        raise ValueError(f"role must be one of {SOC_ROLES + PARTNER_ROLES}")
    partner = await session.get(Partner, partner_id) if partner_id else None
    if partner is None:
        raise ValueError("partner users need a partner")
    return await create_user(session, ctx, email=email, password=password, partner=partner, partner_role=role,
                             display_name=display_name)


async def set_user_active(session: AsyncSession, ctx: AccessContext, user_id: uuid.UUID, active: bool) -> AppUser:
    _user_admin(ctx)
    user = await session.get(AppUser, user_id)
    if user is None or (not ctx.is_soc and user.partner_id != ctx.partner_id):
        raise LookupError("user not found")
    if user.id == ctx.user_id and not active:
        raise ValueError("you cannot deactivate yourself")
    if user.is_active != active:
        record(session, ctx.actor, "activate" if active else "deactivate", "app_user", user.id)
        user.is_active = active
    return user
