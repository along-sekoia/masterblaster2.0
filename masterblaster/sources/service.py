"""Direct sources: configuration (SOC admins), scheduled pulls, snapshots. Every source call is a READ.

Directory sources are registered adapters (directory.py) returning facts in the posture schema
(masterblaster/schema/posture.yml); facts outside it are dropped and counted. BloodHound CE is the one registered
today: the current state of the directory (Active Directory and, through AzureHound, Entra ID).
It runs on the customer's context loop, the tenant's ``context_interval_hours``
(default 6), like the SIEM's telemetry: pull -> posture snapshot -> judged changes; then the customer's derived facts
are recomputed (domain controllers, delegation, Tier Zero, privileged identities). Entra CHANGES (memberships,
consents, account changes) come from the audit logs in the SIEM; there is no Microsoft Graph source (removed
2026-11-22: everything it read is available from the SIEM or BloodHound).
"""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from masterblaster.core.access import AccessContext
from masterblaster.core.audit import record
from masterblaster.core.db import scoped_session
from masterblaster.core.models import Alias, Customer
from masterblaster.core.secrets import SecretBox
from masterblaster.machine.derive import recompute_customer
from masterblaster.scheduler import checkpoint

from . import bloodhound  # noqa: F401 - registers the BloodHound directory source
from .directory import REGISTRY, checked
from .models import SOURCE_KINDS, CustomerSource
from .posture import apply_snapshot

log = logging.getLogger("masterblaster.sources")

SETTINGS = {k.kind: (k.public_settings, k.secret_settings) for k in REGISTRY.values()}  # kind -> (public, secret)


MEMBERSHIP_ALERTS = {"all": "all group membership changes",
                     "privileged": "administrative (privileged) group changes only"}


def membership_alerts(row: CustomerSource) -> str:
    value = (row.settings or {}).get("membership_alerts") or "all"
    return value if value in MEMBERSHIP_ALERTS else "all"


def build(row: CustomerSource, box: SecretBox, transport=None):
    values = {**(row.settings or {}), **json.loads(box.decrypt(row.secrets_encrypted) or "{}")}
    if row.kind not in REGISTRY:
        raise ValueError(f"unsupported source kind {row.kind!r}")
    return REGISTRY[row.kind].build(values, transport)


async def add_source(session: AsyncSession, box: SecretBox, ctx: AccessContext, customer_id: uuid.UUID, *, kind: str,
                     name: str, settings: dict[str, Any]) -> CustomerSource:
    ctx.require_soc_admin()
    if kind not in SOURCE_KINDS:
        raise ValueError(f"kind must be one of {SOURCE_KINDS}")
    public_keys, secret_keys = SETTINGS[kind]
    unknown = set(settings) - set(public_keys) - set(secret_keys)
    if unknown:
        raise ValueError(f"unknown setting(s) {sorted(unknown)}")
    missing = [k for k in (*public_keys[:2], *secret_keys) if not str(settings.get(k) or "").strip()]
    if settings.get("membership_alerts") not in (None, "", *MEMBERSHIP_ALERTS):
        raise ValueError(f"membership_alerts must be one of {sorted(MEMBERSHIP_ALERTS)}")
    if missing:
        raise ValueError(f"missing setting(s) {missing}")
    if await session.get(Customer, customer_id) is None:
        raise LookupError("customer not found")
    row = CustomerSource(customer_id=customer_id, kind=kind, name=(name or kind).strip(),
                      settings={k: settings[k] for k in public_keys if settings.get(k) not in (None, "")},
                      secrets_encrypted=box.encrypt(json.dumps({k: settings[k] for k in secret_keys})))
    session.add(row)
    await session.flush()
    record(session, ctx.actor, "create", "customer_source", row.id, customer_id=customer_id,
           after={"kind": kind, "name": row.name, "settings": row.settings})
    return row


async def set_source_enabled(session: AsyncSession, ctx: AccessContext, source_id: uuid.UUID,
                             enabled: bool) -> CustomerSource:
    ctx.require_soc_admin()
    row = await session.get(CustomerSource, source_id)
    if row is None:
        raise LookupError("source not found")
    if row.enabled != enabled:
        record(session, ctx.actor, "enable" if enabled else "disable", "customer_source", row.id,
               customer_id=row.customer_id)
        row.enabled = enabled
    return row


async def set_membership_alerts(session: AsyncSession, ctx: AccessContext, source_id: uuid.UUID,
                                value: str) -> CustomerSource:
    """Which group membership changes this source sends to the SIEM. Applies to changes detected from now on:
    switching to ``all`` does not release ordinary changes recorded earlier (they would alert late)."""
    ctx.require_soc_admin()
    if value not in MEMBERSHIP_ALERTS:
        raise ValueError(f"membership_alerts must be one of {sorted(MEMBERSHIP_ALERTS)}")
    row = await session.get(CustomerSource, source_id)
    if row is None or row.kind != "bloodhound_ce":
        raise LookupError("BloodHound source not found")
    before = membership_alerts(row)
    if before != value:
        row.settings = {**(row.settings or {}), "membership_alerts": value}
        record(session, ctx.actor, "update", "customer_source", row.id, customer_id=row.customer_id,
               before={"membership_alerts": before}, after={"membership_alerts": value})
    return row


@dataclass
class RunResult:
    stats: dict[str, Any] = field(default_factory=dict)
    changes: int = 0
    error: str | None = None
    customer_id: uuid.UUID | None = None


async def _known_names(engine: AsyncEngine, customer_id: uuid.UUID) -> tuple[set[str], set[str]]:
    async with scoped_session(engine, customer_ids=[customer_id]) as s:
        rows = (await s.execute(select(Alias.entity_type,
                                       Alias.value_norm).where(Alias.customer_id == customer_id))).all()
    return ({v for t, v in rows if t == "host"}, {v for t, v in rows if t == "identity"})


async def run_source(engine: AsyncEngine, box: SecretBox, source_id: uuid.UUID, *, now: datetime | None = None,
                     client=None, job_key: str | None = None) -> RunResult:
    """One pull. Scheduler runs pass ``job_key``: every directory API answer is checkpointed as it arrives, so a pull
    that stops half-way resumes with what it had read; the checkpoint is cleared once the snapshot is applied."""
    now = now or datetime.now(UTC)
    async with scoped_session(engine, all_customers=True) as s:
        row = await s.get(CustomerSource, source_id)
        if row is None:
            raise LookupError("source not found")
        customer = await s.get(Customer, row.customer_id)
    result = RunResult(customer_id=row.customer_id)
    try:
        client = client or build(row, box)
        hosts, identities = await _known_names(engine, customer.id)
        store = checkpoint.CheckpointStore(engine, customer.id, job_key, "directory") if job_key else None
        with checkpoint.using(store):
            pulled = await asyncio.to_thread(
                REGISTRY[row.kind].pull, client,
                known_host=lambda n: n.lower() in hosts or n.lower().split(".")[0] in hosts,
                known_identity=lambda n, sam: n.lower() in identities or (sam or "").lower() in identities,
                stale_days=float((row.settings or {}).get("stale_days") or 30), now=now)
        facts, invalid = checked(pulled.facts)               # only posture-schema records reach the snapshot
        result.stats = {**pulled.stats, "server_version": pulled.server_version, "facts_invalid": len(invalid)}
        if invalid:
            result.stats["facts_invalid_sample"] = invalid[:5]
            log.warning("source %s: %d fact(s) outside the posture schema dropped, e.g. %s", row.name, len(invalid),
                        invalid[0])
        covered = pulled.covered
        async with scoped_session(engine, customer_ids=[customer.id]) as s:
            snap = await apply_snapshot(s, customer.id, row.id, facts, now, membership_alerts=membership_alerts(row),
                                        covered=covered)
            await recompute_customer(s, customer.id)
        result.changes = len(snap.changes)
        result.stats.update(baseline=snap.baseline, complete=snap.complete, held_removals=snap.held_removals,
                            changes=result.changes)
        if store:
            result.stats["resumed_calls"] = store.hits
            await store.clear()                       # the snapshot is applied: nothing left to resume
    except Exception as exc:  # noqa: BLE001 - recorded on the source; retried next interval
        result.error = f"{type(exc).__name__}: {str(exc)[:400]}"
        log.warning("source %s (%s) failed: %s", row.name, row.kind, result.error)
    async with scoped_session(engine, all_customers=True) as s:
        live = await s.get(CustomerSource, source_id)
        live.last_run, live.last_error = now, result.error
        if not result.error:
            live.last_stats = json.loads(json.dumps(result.stats, default=str))
    return result


def context_interval(tenant_settings: dict | None) -> timedelta:
    """The customer's context loop: the tenant's ``context_interval_hours`` (Settings, default 6)."""
    try:
        hours = float((tenant_settings or {}).get("context_interval_hours") or 6)
    except (TypeError, ValueError):
        hours = 6.0
    return timedelta(hours=max(hours, 0.25))


