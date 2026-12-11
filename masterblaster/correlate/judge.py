"""The one place Business Context judges machine-derived facts (docs/POSTURE_CHANGES.md, Phase 6).

``BusinessView`` loads a customer's labels, expected-access rules, active time-bound context and directory group
memberships once; ``access`` judges one subject -> object relation (an observed logon edge or a posture change):
expected or not (with the reason), impact components, and ``severity_hint``.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.business import vocabulary as v
from masterblaster.business.models import AccessRule, ContextItem, EntityLabel
from masterblaster.business.services import context_state
from masterblaster.machine.canonical import LogonType
from masterblaster.machine.models import HostFact
from masterblaster.sources.bloodhound import MEMBERSHIP_KINDS
from masterblaster.sources.models import PostureFact

# Windows logon types -> the vocabulary's "how" (expected-access rules)
HOW = {LogonType.INTERACTIVE: "interactive", LogonType.CACHED_INTERACTIVE: "interactive",
       LogonType.UNLOCK: "interactive", LogonType.CACHED_UNLOCK: "interactive",
       LogonType.REMOTE_INTERACTIVE: "remote_interactive", LogonType.CACHED_REMOTE_INTERACTIVE: "remote_interactive",
       LogonType.NETWORK: "network", LogonType.NETWORK_CLEARTEXT: "network", LogonType.NEW_CREDENTIALS: "network",
       LogonType.SERVICE: "service", LogonType.BATCH: "batch"}
# machine-derived roles -> the vocabulary's asset roles (when no curated asset_role exists)
ROLE_TO_ASSET = {"domain_controller": "domain_controller", "hypervisor": "hypervisor", "backup": "backup",
                 "workstation": "workstation", "dev": "workstation", "web_server": "server",
                 "database_server": "server", "ci_runner": "server"}
BUILTIN_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "nt authority\\system",
                    "nt authority\\local service", "nt authority\\network service"}
SEVERITY = ("info", "low", "medium", "high", "critical")


def how_of(bits: int) -> set[str]:
    return {HOW[lt] for lt in LogonType if bits & lt.bit and lt in HOW}


def excluded_account(account: str) -> str | None:
    """Accounts that are noise in a blast radius: they are listed, never counted."""
    a = (account or "").strip().lower()
    if a in BUILTIN_ACCOUNTS or a.startswith(("dwm-", "umfd-")):
        return "built-in account"
    if a.endswith("$"):
        return "machine account"
    return None


@dataclass
class Verdict:
    expected: bool
    reason: str
    impact: list[str]
    severity_hint: str
    object_criticality: str

    def as_dict(self) -> dict[str, Any]:
        return {"expected": self.expected, "expected_reason": self.reason, "impact": self.impact,
                "severity_hint": self.severity_hint}


@dataclass
class BusinessView:
    customer_id: uuid.UUID
    now: datetime
    labels: dict[uuid.UUID, EntityLabel] = field(default_factory=dict)
    roles: dict[uuid.UUID, str] = field(default_factory=dict)              # host -> machine-derived role
    rules: list[AccessRule] = field(default_factory=list)
    context: list[ContextItem] = field(default_factory=list)              # active maintenance / change items
    groups: dict[uuid.UUID, set[str]] = field(default_factory=dict)       # identity -> directory group names

    @classmethod
    async def load(cls, session: AsyncSession, customer_id: uuid.UUID, now: datetime) -> BusinessView:
        view = cls(customer_id, now)
        view.labels = {lab.entity_id: lab for lab in (await session.scalars(
            select(EntityLabel).where(EntityLabel.customer_id == customer_id))).all()}
        view.roles = {h: r for h, r in (await session.execute(
            select(HostFact.host_id, HostFact.derived_role).where(HostFact.customer_id == customer_id))).all() if r}
        view.rules = [r for r in (await session.scalars(select(AccessRule).where(
            AccessRule.customer_id == customer_id, AccessRule.deleted.is_(False)))).all()
            if not (r.valid_from and r.valid_from > now) and not (r.valid_until and r.valid_until <= now)]
        view.context = [c for c in (await session.scalars(select(ContextItem).where(
            ContextItem.customer_id == customer_id, ContextItem.kind.in_(("maintenance_window",
                                                                          "change_project"))))).all()
            if context_state(c, now) == "active"]
        for ident, group in (await session.execute(select(PostureFact.subject_entity_id, PostureFact.object).where(
                PostureFact.customer_id == customer_id, PostureFact.kind.in_(MEMBERSHIP_KINDS),
                PostureFact.present.is_(True),
                PostureFact.subject_entity_id.is_not(None)))).all():
            view.groups.setdefault(ident, set()).add(group.split("@", 1)[0].strip().lower())
        return view

    def criticality(self, entity_id: uuid.UUID | None) -> str:
        lab = self.labels.get(entity_id) if entity_id else None
        return v.effective_criticality(lab.criticality if lab else None, lab.identity_type if lab else None)

    def asset_role(self, host_id: uuid.UUID | None) -> str | None:
        lab = self.labels.get(host_id) if host_id else None
        return (lab.asset_role if lab and lab.asset_role else None) or ROLE_TO_ASSET.get(self.roles.get(host_id, ""))

    def identity_type(self, identity_id: uuid.UUID | None) -> str | None:
        lab = self.labels.get(identity_id) if identity_id else None
        return lab.identity_type if lab else None

    def access(self, subject_id: uuid.UUID | None, object_id: uuid.UUID | None, *, how: set[str] | None = None,
               object_tier0: bool = False, removal: bool = False) -> Verdict:
        obj_crit = "tier0" if object_tier0 else self.criticality(object_id)
        subj_type = self.identity_type(subject_id)
        obj_label = self.labels.get(object_id) if object_id else None
        sensitivity = list((obj_label.sensitivity if obj_label else []) or [])
        impact = [f"object:{obj_crit}"] + ([f"subject:{subj_type}"] if subj_type else []) + [
            f"sensitivity:{s}" for s in sensitivity]
        expected, reason = False, "no expected-access rule or time-bound context covers this"
        if subject_id is not None:
            for r in self.rules:
                who = ((r.who_kind == "identity" and r.who_value == str(subject_id))
                       or (r.who_kind == "identity_type" and subj_type == r.who_value)
                       or (r.who_kind == "group" and r.who_value.strip().lower() in self.groups.get(subject_id, ())))
                target = ((r.target_kind in ("host", "application") and r.target_value == str(object_id))
                          or (r.target_kind == "asset_role" and self.asset_role(object_id) == r.target_value)
                          or (r.target_kind == "criticality" and obj_crit == r.target_value))
                manner = not r.how or not how or how <= set(r.how)
                if who and target and manner:
                    expected, reason = True, f"expected-access rule: {r.reason}"
                    break
        if not expected:
            ids = {str(i) for i in (subject_id, object_id) if i}
            for item in self.context:
                if ids & {e.get("id") for e in item.entities}:
                    expected, reason = True, f"{item.kind.replace('_', ' ')}: {item.title}"
                    break
        if expected:
            severity = "low" if obj_crit in ("tier0", "critical") else "info"
        elif removal:
            severity = "low" if obj_crit == "tier0" else "info"
        elif obj_crit == "tier0" or subj_type == "break_glass":
            severity = "critical"
        elif obj_crit == "critical" or subj_type == "executive_vip" or any(s.startswith("regulated_")
                                                                          for s in sensitivity):
            severity = "high"
        else:
            severity = "medium"
        return Verdict(expected, reason, impact, severity, obj_crit)
