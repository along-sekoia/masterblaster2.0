"""Operator actions for publishing (SOC admins). Run in an all-customer session; access is checked here.

Reads (always allowed): destination plan, status, event preview.
Platform writes (refused by the connector unless the tenant's ``allow_writes`` is on, and only on an explicit
action): provisioning a destination. Sending itself happens in the worker (``engine.run_once``).
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.connectors.base import ProvisioningPlan
from masterblaster.core.access import AccessContext
from masterblaster.core.audit import record
from masterblaster.core.models import Customer, Tenant
from masterblaster.core.secrets import SecretBox
from masterblaster.core.tenancy import connector_for

from .engine import connector_customer, reconcile, send_blockers
from .models import CustomerDestination, Outbox, SnapshotRun
from .records import collect, customer_info, to_event


async def _customer_and_tenant(session: AsyncSession, customer_id: uuid.UUID) -> tuple[Customer, Tenant]:
    customer = await session.get(Customer, customer_id)
    if customer is None:
        raise LookupError("customer not found")
    return customer, await session.get(Tenant, customer.tenant_id)


async def set_tenant_switches(session: AsyncSession, ctx: AccessContext, tenant_id: uuid.UUID, *,
                              allow_writes: bool | None = None, send_enabled: bool | None = None) -> Tenant:
    ctx.require_soc_admin()
    tenant = await session.get(Tenant, tenant_id)
    if tenant is None:
        raise LookupError("Tenant not found")
    for name, value in (("allow_writes", allow_writes), ("send_enabled", send_enabled)):
        if value is not None and getattr(tenant, name) != value:
            record(session, ctx.actor, f"set_{name}", "tenant", tenant.id, before={name: getattr(tenant, name)},
                   after={name: value})
            setattr(tenant, name, value)
    return tenant


async def plan_destination(session: AsyncSession, box: SecretBox, ctx: AccessContext,
                           customer_id: uuid.UUID) -> ProvisioningPlan:
    """Read-only: what exists in the SIEM for this customer and what provisioning would create."""
    ctx.require_soc_admin()
    customer, tenant = await _customer_and_tenant(session, customer_id)
    return await asyncio.to_thread(connector_for(tenant, box).plan, connector_customer(customer))


async def provision(session: AsyncSession, box: SecretBox, ctx: AccessContext, customer_id: uuid.UUID) -> dict[str,
                                                                                                               str]:
    """PLATFORM WRITE when something is missing: creates the customer's destination in the SIEM and stores it.
    The connector refuses unless the tenant's platform writes are on."""
    ctx.require_soc_admin()
    customer, tenant = await _customer_and_tenant(session, customer_id)
    connector = connector_for(tenant, box)
    plan = await asyncio.to_thread(connector.plan, connector_customer(customer))
    destination = await asyncio.to_thread(connector.apply, connector_customer(customer), plan)
    row = await session.get(CustomerDestination, customer.id)
    if row is None:
        row = CustomerDestination(customer_id=customer.id)
        session.add(row)
    row.reference = dict(destination.reference)
    if destination.secret:
        row.secret_encrypted = box.encrypt(destination.secret)
    row.provisioned_at, row.provisioned_by = datetime.now(UTC), ctx.email
    record(session, ctx.actor, "provision", "customer", customer.id, customer_id=customer.id,
           after={"reference": row.reference, "created": plan.to_create, "secret_stored": bool(destination.secret)})
    return row.reference


async def preview(session: AsyncSession, ctx: AccessContext, customer_id: uuid.UUID, limit: int = 50) -> list[dict]:
    """The events a full send would contain right now (nothing is queued or sent)."""
    ctx.require_soc_admin()
    now = datetime.now(UTC)
    info = await customer_info(session, customer_id)
    records = await collect(session, customer_id, now)
    return [to_event(r, info, version=0, sync_type="preview", now=now) for r in records[:limit]]


async def request_snapshot(session: AsyncSession, ctx: AccessContext, customer_id: uuid.UUID) -> str:
    """Queue a full send now. Only for customers that can send (it would otherwise just sit in the queue)."""
    ctx.require_soc_admin()
    customer, tenant = await _customer_and_tenant(session, customer_id)
    dest = await session.get(CustomerDestination, customer.id)
    blockers = send_blockers(tenant, customer, dest is not None)
    if blockers:
        raise ValueError("cannot send: " + "; ".join(blockers))
    res = await reconcile(session, customer.id, datetime.now(UTC), force_snapshot=True, trigger="manual")
    record(session, ctx.actor, "request_snapshot", "customer", customer.id, customer_id=customer.id,
           after={"snapshot_id": res.snapshot_id, "events": res.queued})
    return res.snapshot_id


async def status(session: AsyncSession, customer_id: uuid.UUID) -> dict[str, Any]:
    customer, tenant = await _customer_and_tenant(session, customer_id)
    dest = await session.get(CustomerDestination, customer.id)
    counts = dict((await session.execute(select(Outbox.status, func.count()).where(Outbox.customer_id == customer.id)
                                         .group_by(Outbox.status))).all())
    head = await session.scalar(select(Outbox).where(Outbox.customer_id == customer.id, Outbox.status == "pending")
                                .order_by(Outbox.id).limit(1))
    runs = (await session.scalars(select(SnapshotRun).where(SnapshotRun.customer_id == customer.id)
                                  .order_by(SnapshotRun.started_at.desc()).limit(10))).all()
    recent = (await session.scalars(select(Outbox).where(Outbox.customer_id == customer.id)
                                    .order_by(Outbox.id.desc()).limit(25))).all()
    return {"customer": customer, "tenant": tenant, "destination": dest,
            "blockers": send_blockers(tenant, customer, dest is not None),
            "pending": counts.get("pending", 0), "sent": counts.get("sent", 0),
            "retrying": head if head is not None and head.attempts > 0 else None, "runs": runs, "recent": recent}
