"""Tenants (tenants), customers and partners.

* A tenant's settings are validated against its connector's ``settings_schema()``; fields of kind ``secret`` are
  stored only encrypted (``SecretBox``) and never written to the audit log.
* Customers are discovered through the connector's TenantDirectory (``sync_customers``) and assigned to partners.
* All functions take an ``AsyncSession`` opened with ``core.db.scoped_session``; tenant/partner administration and
  customer sync require an all-customer (SOC/system) session.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.connectors import Capability, create
from masterblaster.connectors.base import Connector, SettingField
from masterblaster.connectors.registry import connector_class

from .audit import Actor, record
from .models import Customer, Partner, Tenant
from .secrets import SecretBox


class TenancyError(ValueError):
    pass


def _schema_for(siem_type: str) -> list[SettingField]:
    try:
        return connector_class(siem_type).settings_schema()
    except KeyError as exc:
        raise TenancyError(f"Unknown SIEM type '{siem_type}'") from exc


def _split_settings(siem_type: str, values: dict[str, Any], *, partial: bool) -> tuple[dict, dict]:
    schema = {f.name: f for f in _schema_for(siem_type)}
    unknown = set(values) - set(schema)
    if unknown:
        raise TenancyError(f"Unknown setting(s) for {siem_type}: {sorted(unknown)}")
    public, secret = {}, {}
    for name, field in schema.items():
        value = values.get(name)
        if value in (None, ""):
            if field.required and not partial:
                raise TenancyError(f"Setting '{name}' is required for {siem_type}")
            continue
        if field.kind == "select" and field.options and value not in field.options:
            raise TenancyError(f"Setting '{name}' must be one of {list(field.options)}")
        (secret if field.kind == "secret" else public)[name] = value
    return public, secret


async def create_tenant(session: AsyncSession, box: SecretBox, actor: Actor, *, name: str, siem_type: str,
                        settings: dict[str, Any], allow_writes: bool = False) -> Tenant:
    public, secret = _split_settings(siem_type, settings, partial=False)
    tenant = Tenant(name=name.strip(), siem_type=siem_type, settings=public, allow_writes=allow_writes,
                    secrets_encrypted=box.encrypt(json.dumps(secret)) if secret else None)
    session.add(tenant)
    await session.flush()
    record(session, actor, "create", "tenant", tenant.id,
           after={"name": tenant.name, "siem_type": siem_type, "settings": public,
                  "secret_fields_set": sorted(secret), "allow_writes": allow_writes})
    return tenant


async def update_tenant_settings(session: AsyncSession, box: SecretBox, actor: Actor, tenant: Tenant,
                                 settings: dict[str, Any]) -> Tenant:
    """Partial update; a secret field left empty keeps its current value."""
    public, secret = _split_settings(tenant.siem_type, settings, partial=True)
    before = {"settings": dict(tenant.settings)}
    tenant.settings = {**tenant.settings, **public}
    if secret:
        current = json.loads(box.decrypt(tenant.secrets_encrypted) or "{}")
        tenant.secrets_encrypted = box.encrypt(json.dumps({**current, **secret}))
    record(session, actor, "update", "tenant", tenant.id, before=before,
           after={"settings": tenant.settings, "secret_fields_changed": sorted(secret)})
    return tenant


async def set_allow_writes(session: AsyncSession, actor: Actor, tenant: Tenant, allow: bool) -> None:
    record(session, actor, "set_allow_writes", "tenant", tenant.id, before={"allow_writes": tenant.allow_writes},
           after={"allow_writes": allow})
    tenant.allow_writes = allow


def connector_for(tenant: Tenant, box: SecretBox) -> Connector:
    """Instantiate the tenant's connector with decrypted settings. Never log the result's settings."""
    secret = json.loads(box.decrypt(tenant.secrets_encrypted) or "{}")
    return create(tenant.siem_type, {**tenant.settings, **secret}, allow_writes=tenant.allow_writes)


@dataclass
class SyncResult:
    created: list[str]
    updated: list[str]
    unchanged: int
    missing: list[str]       # known locally but no longer reported by the SIEM (kept; flagged, never deleted)


async def sync_customers(session: AsyncSession, box: SecretBox, actor: Actor, tenant: Tenant,
                      connector: Connector | None = None) -> SyncResult:
    """Upsert the tenant's customers from the SIEM directory. Requires an all-customer session."""
    connector = connector or connector_for(tenant, box)
    if Capability.DIRECTORY not in connector.capabilities():
        raise TenancyError(f"{tenant.siem_type} connector cannot list customers; add them manually")
    remote = {s.external_id: s for s in connector.list_customers()}
    existing = {s.external_id: s for s in (await session.scalars(
        select(Customer).where(Customer.tenant_id == tenant.id))).all()}
    now = datetime.now(UTC)
    result = SyncResult([], [], 0, [])
    for ext_id, rs in remote.items():
        local = existing.get(ext_id)
        if local is None:
            local = Customer(tenant_id=tenant.id, external_id=ext_id, name=rs.name,
                          parent_external_id=rs.parent_external_id, attributes=dict(rs.attributes), last_seen_at=now)
            session.add(local)
            await session.flush()
            record(session, actor, "discover", "customer", local.id, customer_id=local.id,
                   after={"name": rs.name, "external_id": ext_id})
            result.created.append(rs.name)
            continue
        changes = {}
        if local.name != rs.name:
            changes["name"] = (local.name, rs.name)
            local.name = rs.name
        if local.parent_external_id != rs.parent_external_id:
            changes["parent_external_id"] = (local.parent_external_id, rs.parent_external_id)
            local.parent_external_id = rs.parent_external_id
        if rs.attributes and {**(local.attributes or {}), **rs.attributes} != (local.attributes or {}):
            local.attributes = {**(local.attributes or {}), **rs.attributes}     # e.g. the parent's display name
        local.last_seen_at = now
        if changes:
            record(session, actor, "update", "customer", local.id, customer_id=local.id,
                   before={k: v[0] for k, v in changes.items()}, after={k: v[1] for k, v in changes.items()})
            result.updated.append(rs.name)
        else:
            result.unchanged += 1
    result.missing = sorted(s.name for ext, s in existing.items() if ext not in remote)
    return result


async def create_partner(session: AsyncSession, actor: Actor, name: str) -> Partner:
    partner = Partner(name=name.strip())
    session.add(partner)
    await session.flush()
    record(session, actor, "create", "partner", partner.id, after={"name": partner.name})
    return partner


async def assign_customer(session: AsyncSession, actor: Actor, customer: Customer, partner: Partner | None) -> None:
    before = {"partner_id": customer.partner_id}
    customer.partner_id = partner.id if partner else None
    record(session, actor, "assign_partner", "customer", customer.id, customer_id=customer.id, before=before,
           after={"partner_id": customer.partner_id})


async def set_customer_enabled(session: AsyncSession, actor: Actor, customer: Customer, enabled: bool) -> None:
    record(session, actor, "enable" if enabled else "disable", "customer", customer.id, customer_id=customer.id,
           before={"enabled": customer.enabled}, after={"enabled": enabled})
    customer.enabled = enabled


async def customer_ids_for_partner(session: AsyncSession, partner_id: uuid.UUID) -> list[uuid.UUID]:
    """Used to build a partner user's session. Must run in an all-customer (system) session."""
    return list((await session.scalars(select(Customer.id).where(Customer.partner_id == partner_id))).all())
