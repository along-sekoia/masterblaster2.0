"""Agent guidance per tenant (SOC admins), and pilot tooling. Rendering and evidence are READS; applying
guidance or runbooks is a PLATFORM WRITE the connector refuses unless platform writes are on.
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.connectors.base import Capability
from masterblaster.core.access import AccessContext
from masterblaster.core.audit import record
from masterblaster.core.models import Customer, Tenant
from masterblaster.core.secrets import SecretBox
from masterblaster.core.tenancy import connector_for
from masterblaster.correlate.rules import STARTER_RULES
from masterblaster.publish.models import CustomerDestination, Outbox, SnapshotRun

from . import guidance as g


async def _tenant(session: AsyncSession, ctx: AccessContext, tenant_id: uuid.UUID) -> Tenant:
    ctx.require_soc_admin()
    tenant = await session.get(Tenant, tenant_id)
    if tenant is None:
        raise LookupError("Tenant not found")
    return tenant


async def render(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID) -> dict[str, Any]:
    tenant = await _tenant(session, ctx, tenant_id)
    connector = connector_for(tenant, box)
    caps = connector.capabilities()
    r = connector.render_conditions
    return {"tenant": tenant, "instructions": g.instructions(r), "runbook_block": g.runbook_block(r),
            "guidance_apply": Capability.AGENT_GUIDANCE_APPLY in caps and tenant.siem_type != "sekoia",
            "runbooks": Capability.RUNBOOKS in caps and hasattr(connector, "apply_runbook"),
            "guidance_version": g.GUIDANCE_VERSION}


async def apply_guidance(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID) -> str:
    """PLATFORM WRITE: store the agent guidance where the SIEM supports it (Elastic AI Assistant system prompt)."""
    data = await render(session, box, ctx, tenant_id)
    connector = connector_for(data["tenant"], box)
    result = await asyncio.to_thread(connector.apply_guidance, None, data["instructions"])
    record(session, ctx.actor, "apply_agent_guidance", "tenant", tenant_id,
           after={"version": g.GUIDANCE_VERSION, "result": result})
    return result


async def list_rules(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID) -> list[dict]:
    """Read: the SIEM's rules, MasterBlaster starter rules first."""
    tenant = await _tenant(session, ctx, tenant_id)
    connector = connector_for(tenant, box)
    if not hasattr(connector, "list_rules"):
        return []
    rules = await asyncio.to_thread(connector.list_rules)
    starters = {r["name"] for r in STARTER_RULES}
    return sorted(rules, key=lambda r: (r.get("name") not in starters, (r.get("name") or "").lower()))


async def apply_runbooks(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID,
                         rule_uuids: list[str], *, remove: bool = False) -> list[dict[str, Any]]:
    """PLATFORM WRITE: add (or remove) MasterBlaster's managed block in the chosen rules' runbooks. The previous
    runbook text of every changed rule is kept in the audit log for rollback."""
    data = await render(session, box, ctx, tenant_id)
    if not data["runbooks"]:
        raise ValueError(f"{data['tenant'].siem_type} has no per-rule runbooks")
    connector = connector_for(data["tenant"], box)
    out = []
    for uid in rule_uuids:
        res = await asyncio.to_thread(connector.apply_runbook, uid, data["runbook_block"], remove=remove)
        if res["changed"]:
            record(session, ctx.actor, "remove_runbook_block" if remove else "apply_runbook_block", "tenant",
                   tenant_id, before={"rule": uid, "runbook": res["previous"]}, after={"rule": uid})
        out.append({"rule_uuid": uid, "changed": res["changed"]})
    return out


def runbook_states(tenant: Tenant) -> dict[str, bool]:
    """On / off per SIEM rule (by rule id): whether its runbook carries MasterBlaster's managed block."""
    return {k: bool(v) for k, v in ((tenant.settings or {}).get("runbooks") or {}).items()}


async def set_runbook(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID,
                      rule_uuid: str, on: bool) -> str:
    """Save the choice; when platform writes are on, also apply it (PLATFORM WRITE: add / remove the block)."""
    tenant = await _tenant(session, ctx, tenant_id)
    tenant.settings = {**(tenant.settings or {}), "runbooks": {**runbook_states(tenant), rule_uuid: on}}
    record(session, ctx.actor, "update", "tenant", tenant_id, after={"runbook_rule": rule_uuid, "enabled": on})
    if not tenant.allow_writes:
        return "Saved. Platform writes are off for this connection: it applies once they are on."
    res = await apply_runbooks(session, box, ctx, tenant_id, [rule_uuid], remove=not on)
    return f"Runbook block {'added' if on else 'removed'}" if res[0]["changed"] else "Already as chosen."


async def apply_saved_runbooks(session: AsyncSession, box: SecretBox, ctx: AccessContext,
                               tenant_id: uuid.UUID) -> str:
    """PLATFORM WRITE: bring every rule's runbook in line with the saved choices."""
    tenant = await _tenant(session, ctx, tenant_id)
    states = runbook_states(tenant)
    on = [u for u, v in states.items() if v]
    off = [u for u, v in states.items() if not v]
    changed = 0
    for uids, remove in ((on, False), (off, True)):
        if uids:
            changed += sum(r["changed"] for r in await apply_runbooks(session, box, ctx, tenant_id, uids,
                                                                      remove=remove))
    return f"Runbooks in line with the saved choices: {changed} changed, {len(states) - changed} already so."


# --- pilot ------------------------------------------------------------------------------------------------------------


async def readiness(session: AsyncSession, customer_id: uuid.UUID) -> list[dict[str, Any]]:
    """Read-only checklist for piloting one customer: is MasterBlaster context in its SIEM and fresh?"""
    customer = await session.get(Customer, customer_id)
    if customer is None:
        raise LookupError("customer not found")
    tenant = await session.get(Tenant, customer.tenant_id)
    dest = await session.get(CustomerDestination, customer.id)
    run = await session.scalar(select(SnapshotRun).where(SnapshotRun.customer_id == customer.id)
                               .order_by(SnapshotRun.started_at.desc()).limit(1))
    stuck = await session.scalar(select(Outbox).where(Outbox.customer_id == customer.id, Outbox.status == "pending",
                                                      Outbox.attempts > 0).limit(1))
    types = set((await session.scalars(select(Outbox.payload["masterblaster"]["context"]["type"].astext).where(
        Outbox.customer_id == customer.id, Outbox.status == "sent").distinct())).all())
    week = datetime.now(UTC) - timedelta(days=8)

    def item(name: str, ok: bool, detail: str) -> dict[str, Any]:
        return {"check": name, "ok": ok, "detail": detail}

    return [
        item("Platform writes and sending on for the tenant", tenant.allow_writes and tenant.send_enabled,
             f"writes {'on' if tenant.allow_writes else 'off'}, sending {'on' if tenant.send_enabled else 'off'}"),
        item("Publishing on and destination provisioned", customer.enabled and dest is not None,
             "ready" if customer.enabled and dest else "turn publishing on and provision the destination"),
        item("A full snapshot delivered in the last week", bool(run and run.delivered_at and run.started_at >= week),
             f"last snapshot {run.id} ({run.started_at:%Y-%m-%d})" if run else "no snapshot yet"),
        item("Last snapshot verified in the SIEM", bool(run and run.verify_status == "ok"),
             (run.verify_detail or run.verify_status or "waiting") if run else "no snapshot yet"),
        item("Delivery not retrying", stuck is None, "ok" if stuck is None else f"retrying: {stuck.last_error}"),
        item("Business context published", bool(types & {"host", "identity", "application", "access_rule"}),
             ", ".join(sorted(types)) or "nothing sent yet"),
        item("Machine-derived profiles published (telemetry collection on)",
             bool(types & {"asset_profile", "identity_profile"}),
             "profiles sent" if types & {"asset_profile", "identity_profile"} else
             f"collection {'on' if customer.collect_enabled else 'off'}; no profiles sent yet"),
        item("Telemetry collection on", customer.collect_enabled, "on" if customer.collect_enabled else "off"),
    ]


CITES = ("masterblaster", "masterblaster.context")


async def evidence(session: AsyncSession, box: SecretBox, ctx: AccessContext, customer_id: uuid.UUID,
                   days: int = 7) -> dict[str, Any]:
    """READ: what the SIEM's AI agent did with this customer's alerts in the last ``days``: alerts with a verdict, and
    how many verdict analyses cite MasterBlaster context. Sekoia only (alerts API); other SIEMs: manual review."""
    ctx.require_soc_admin()
    customer = await session.get(Customer, customer_id)
    tenant = await session.get(Tenant, customer.tenant_id)
    if tenant.siem_type != "sekoia":
        return {"supported": False, "note": f"{tenant.siem_type}: review the AI Assistant conversations by hand"}
    connector = connector_for(tenant, box)
    now = datetime.now(UTC)
    window = f"{(now - timedelta(days=days)):%Y-%m-%dT%H:%M:%S.000Z},{now:%Y-%m-%dT%H:%M:%S.999Z}"
    alerts = await asyncio.to_thread(connector._paged, "/v1/sic/alerts", **{
        "match[community_uuid]": customer.external_id, "date[updated_at]": window})
    catalogue = await asyncio.to_thread(connector._paged, "/v1/sic/custom_verdicts")
    labels = {v.get("uuid"): v.get("label") for v in catalogue}

    def decided(a: dict) -> bool:
        """A verdict someone (Roy or an analyst) actually set: the list API always carries the default verdict
        uuid, with no analysis and no author, so only authored verdicts count."""
        v = a.get("verdict") or {}
        return bool(v.get("analysis") or v.get("updated_by"))

    with_verdict = [a for a in alerts if decided(a)]
    citing = [a for a in with_verdict if any(c in ((a.get("verdict") or {}).get("analysis") or "").lower()
                                             for c in CITES)]
    by_type: dict[str, int] = {}
    for a in with_verdict:
        t = (a.get("verdict") or {}).get("updated_by_type") or "unknown"
        by_type[t] = by_type.get(t, 0) + 1
    return {"supported": True, "days": days, "alerts": len(alerts), "with_verdict": len(with_verdict),
            "verdicts_by": by_type, "citing_masterblaster": len(citing),
            "examples": [{"short_id": a.get("short_id"), "title": a.get("title") or a.get("rule", {}).get("name"),
                          "verdict": labels.get(a.get("verdict_uuid") or a["verdict"].get("uuid"), "?"),
                          "analysis": (a["verdict"].get("analysis") or "")[:400]} for a in citing[:10]]}
