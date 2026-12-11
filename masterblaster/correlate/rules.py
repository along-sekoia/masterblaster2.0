"""Starter SIEM detection rules on MasterBlaster events (docs/POSTURE_CHANGES.md "Native SIEM rules").

SIEM-neutral definitions: conditions ``{"field", "op": "eq"|"in"|"exists", "value"}``, AND-ed. Each connector renders
them (Elastic: KQL query rules; Sekoia: Sigma). Rendering is a read; applying is a PLATFORM WRITE that the connector
refuses unless the tenant's platform writes are on, and only on an explicit SOC-admin action.
"""
from __future__ import annotations

import asyncio
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.connectors.base import Capability
from masterblaster.core.access import AccessContext
from masterblaster.core.audit import record
from masterblaster.core.models import Tenant
from masterblaster.core.secrets import SecretBox
from masterblaster.core.tenancy import connector_for

NS = "masterblaster.context"
BASE = [{"field": "event.dataset", "op": "eq", "value": "masterblaster.context"}]


def _posture(*extra: dict) -> list[dict]:
    return BASE + [{"field": f"{NS}.type", "op": "eq", "value": "posture_change"}, *extra]


STARTER_RULES: list[dict[str, Any]] = [
    {"name": "MasterBlaster - critical unexpected posture change", "severity": "critical",
     "description": "A directory change (BloodHound / Entra) that business context does not expect, on Tier Zero or "
                    "by a break-glass account. Read masterblaster.context.guidance.",
     "conditions": _posture({"field": f"{NS}.expected", "op": "eq", "value": False},
                            {"field": f"{NS}.severity_hint", "op": "eq", "value": "critical"})},
    {"name": "MasterBlaster - high unexpected posture change", "severity": "high",
     "description": "An unexpected directory change on a critical asset, an executive, or regulated data.",
     "conditions": _posture({"field": f"{NS}.expected", "op": "eq", "value": False},
                            {"field": f"{NS}.severity_hint", "op": "eq", "value": "high"})},
    {"name": "MasterBlaster - Tier Zero control added", "severity": "critical",
     "description": "A principal gained control over a Tier Zero object (possible domain-compromise path).",
     "conditions": _posture({"field": f"{NS}.change.kind", "op": "eq", "value": "tier0_control_added"},
                            {"field": f"{NS}.expected", "op": "eq", "value": False})},
    {"name": "MasterBlaster - Global Administrator assigned", "severity": "high",
     "description": "An Entra ID Global Administrator role was assigned.",
     "conditions": _posture({"field": f"{NS}.change.kind", "op": "eq", "value": "entra_role_added"},
                            {"field": f"{NS}.change.object", "op": "eq", "value": "Global Administrator"})},
    {"name": "MasterBlaster - unexpected access to a Tier Zero asset", "severity": "high",
     "description": "A Tier Zero asset's observed logons include accounts no expected-access rule covers.",
     "conditions": BASE + [{"field": f"{NS}.type", "op": "eq", "value": "asset_profile"},
                           {"field": f"{NS}.criticality", "op": "eq", "value": "tier0"},
                           {"field": f"{NS}.blast.unexpected", "op": "exists"}]},
    {"name": "MasterBlaster - unexpected group membership change", "severity": "low",
     "description": "An account joined an ordinary (non-privileged) AD group that business context does not expect. "
                    "Privileged groups are covered by the critical / high rules.",
     "conditions": _posture({"field": f"{NS}.change.kind", "op": "eq", "value": "group_membership_added"},
                            {"field": f"{NS}.expected", "op": "eq", "value": False})},
]


async def render(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID,
                 rules: list[dict] | None = None) -> dict[str, Any]:
    ctx.require_soc_admin()
    tenant = await session.get(Tenant, tenant_id)
    if tenant is None:
        raise LookupError("Tenant not found")
    connector = connector_for(tenant, box)
    if Capability.DETECTION_RULES_RENDER not in connector.capabilities():
        raise ValueError(f"{tenant.siem_type} cannot render detection rules")
    return {"tenant": tenant, "rules": rules or STARTER_RULES,
            "artifacts": connector.render_rules(rules or STARTER_RULES),
            "can_apply": Capability.DETECTION_RULES_APPLY in connector.capabilities()}


def starter_states(tenant: Tenant) -> dict[str, bool]:
    """On / off per starter rule, from the tenant's settings (off until someone turns a rule on)."""
    saved = (tenant.settings or {}).get("starter_rules") or {}
    return {r["name"]: bool(saved.get(r["name"], False)) for r in STARTER_RULES}


async def set_starter_rule(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID,
                           name: str, on: bool) -> str:
    """Save the choice; when platform writes are on, also apply it (PLATFORM WRITE: create / enable or disable the
    rule in the SIEM). With writes off the choice waits for ``apply_saved``. Returns what happened, for the user."""
    ctx.require_soc_admin()
    tenant = await session.get(Tenant, tenant_id)
    if tenant is None:
        raise LookupError("Tenant not found")
    if name not in {r["name"] for r in STARTER_RULES}:
        raise ValueError("unknown starter rule")
    states = {**starter_states(tenant), name: on}
    tenant.settings = {**(tenant.settings or {}), "starter_rules": states}
    record(session, ctx.actor, "update", "tenant", tenant_id, after={"starter_rule": name, "enabled": on})
    return await _push(session, box, ctx, tenant, [name])


async def apply_saved(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID) -> str:
    """PLATFORM WRITE: bring the SIEM in line with every saved on / off choice."""
    ctx.require_soc_admin()
    tenant = await session.get(Tenant, tenant_id)
    if tenant is None:
        raise LookupError("Tenant not found")
    return await _push(session, box, ctx, tenant, [r["name"] for r in STARTER_RULES])


async def _push(session, box, ctx, tenant: Tenant, names: list[str]) -> str:
    connector = connector_for(tenant, box)
    if Capability.DETECTION_RULES_APPLY not in connector.capabilities():
        return "Saved. This SIEM connector cannot apply rules: create them by hand from the preview."
    if not tenant.allow_writes:
        return "Saved. Platform writes are off for this connection: it applies once they are on."
    states = starter_states(tenant)
    chosen = [r for r in STARTER_RULES if r["name"] in names]
    artifacts = [{**a, "enabled": states[r["name"]]} for r, a in zip(chosen, connector.render_rules(chosen),
                                                                       strict=True)]
    done = await asyncio.to_thread(connector.apply_rules, None, artifacts)
    record(session, ctx.actor, "apply_detection_rules", "tenant", tenant.id,
           after={"rules": {n: states[n] for n in names}})
    on = [n for n in names if states[n]]
    return (f"Applied in the SIEM: {len(on)} on, {len(names) - len(on)} off"
            f"{'' if len(done) == len(names) else ' (rules never created there were left absent)'}.")


async def apply(session: AsyncSession, box: SecretBox, ctx: AccessContext, tenant_id: uuid.UUID,
                rules: list[dict] | None = None) -> list[str]:
    """PLATFORM WRITE: create or update the rules in the SIEM (refused unless platform writes are on)."""
    rendered = await render(session, box, ctx, tenant_id, rules)
    connector = connector_for(rendered["tenant"], box)
    done = await asyncio.to_thread(connector.apply_rules, None, rendered["artifacts"])
    record(session, ctx.actor, "apply_detection_rules", "tenant", tenant_id, after={"rules": done})
    return done
