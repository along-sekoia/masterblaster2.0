"""What a customer publishes, and how one record becomes a SIEM event.

``collect(session, customer, now)`` builds the CURRENT state of every publishable record of a customer:
labelled hosts / identities / applications, expected-access rules, time-bound context and known addresses, plus
one digest. Each record carries its full state (no partial updates), a deterministic fingerprint (what changed?),
precomputed ``match_keys`` (every lowercase alias, so a SIEM rule or AI agent matches an alert field exactly) and
plain-language ``guidance``. ``to_event`` adds the per-send parts (version, timestamp, sync type, snapshot).

Event field names come from ``schema/fields.yml``; a test asserts that every emitted key is declared there.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.business import vocabulary as v
from masterblaster.business.models import AccessRule, ContextItem, EntityLabel
from masterblaster.business.services import context_state
from masterblaster.core.entities import ENTITY_MODELS
from masterblaster.core.models import Alias, Customer, KnownAddress, Partner
from masterblaster.sources.models import CustomerSource, PostureChange, PostureSnapshot

NS = "masterblaster.context"
SCHEMA_VERSION = 4          # = schema/fields.yml version (v4: scope_id renamed customer_id)
DATASET = "masterblaster.context"
RETAIN_ENDED = timedelta(days=30)        # expired/closed rules and context stay published this long, then revoke


@dataclass
class Record:
    record_id: str
    type: str
    state: str
    fields: dict[str, Any]                       # masterblaster.context.<key> (without the namespace)
    # ECS part of the event. ONLY lookup fields (related.hosts / related.user / related.ip): never the detection
    # fields (host.*, user.*, process.*, file.*, ...). Context events describe policy, not activity; SIEM detection
    # rules match those fields and would alert on MasterBlaster's own events (seen live: an application entry
    # "mimikatz.exe" with process.name raised a HackTools alert).
    ecs: dict[str, Any] = field(default_factory=dict)
    # Dotted paths of ``fields`` that move with every batch of telemetry (counts, prose built from counts). They are
    # sent, but a change in them alone does not make the record "changed": MasterBlaster polls continuously and
    # publishes only changes of meaning. The weekly full snapshot refreshes them.
    volatile: tuple[str, ...] = ()

    @property
    def fingerprint(self) -> str:
        meaning = json.loads(json.dumps(self.fields, default=str))
        for path in self.volatile:
            *parents, leaf = path.split(".")
            node = meaning
            for p in parents:
                node = node.get(p) if isinstance(node, dict) else None
            if isinstance(node, dict):
                node.pop(leaf, None)
        blob = json.dumps({"state": self.state, "fields": meaning, "ecs": self.ecs}, sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()


# what moves with every telemetry batch in a profile: totals, logon descriptions with counts, prose built from them.
# Meaning stays in the fingerprint: criticality, role, privileged, importance, exposure, unexpected accounts / hosts.
PROFILE_VOLATILE = ("summary", "guidance", "observed.summary", "blast.count", "blast.excluded_count", "blast.items",
                    "blast.summary")


OPEN_RISK_STATES = ("atRisk", "confirmedCompromised")          # Entra ID Protection riskState still to act on
RISK_RANK = {"low": 1, "medium": 2, "high": 3}


@dataclass
class CustomerInfo:
    id: uuid.UUID
    name: str
    external_id: str
    partner: str | None


def _h(value: str | None) -> str:
    return (value or "").replace("_", " ")


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z") if value else None


def _keys(*groups) -> list[str]:
    out: set[str] = set()
    for g in groups:
        for x in g or []:
            if x:
                out.add(str(x).strip().lower())
    return sorted(out)


def _window(start: datetime | None, end: datetime | None) -> str:
    if start and end:
        return f" from {start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} UTC"
    if end:
        return f" until {end:%Y-%m-%d %H:%M} UTC"
    if start:
        return f" from {start:%Y-%m-%d %H:%M} UTC"
    return ""


def _window_state(start: datetime | None, end: datetime | None, now: datetime) -> str:
    if end and end <= now:
        return "expired"
    if start and start > now:
        return "scheduled"
    return "active"


# --- guidance ------------------------------------------------------------------------------------------------------

_IDENTITY_GUIDANCE = {
    "it_admin": "IT administrator: admin tools and remote access by this account are usually expected; "
                "check the time, source and target.",
    "executive_vip": "Executive / VIP: phishing, account-takeover and mailbox alerts deserve priority.",
    "service_account": "Service account: interactive or remote-interactive sign-ins are unusual and worth a look.",
    "shared_account": "Shared account: attribute activity to a person through other evidence.",
    "break_glass": "Break-glass account: any use outside an approved emergency should be escalated.",
    "msp_technician": "MSP technician: remote management activity is expected during their work.",
    "vendor": "Vendor account: access should match the vendor's contracted systems and hours.",
    "contractor": "Contractor: access should match their engagement.",
}
_TRUST_GUIDANCE = {
    "approved": "Approved application: its use alone is not suspicious.",
    "prohibited": "Prohibited application: any execution should be investigated.",
    "under_review": "Under review: treat as unknown until a decision is made.",
}


def _criticality_guidance(crit: str) -> str:
    if crit in ("tier0", "critical"):
        return f"Criticality {crit}: treat unexpected administrative access, new services, credential use or " \
               "changes on it as high priority."
    if crit == "high":
        return "Criticality high: prioritise above standard assets."
    return ""


# --- collection ----------------------------------------------------------------------------------------------------


async def customer_info(session: AsyncSession, customer_id: uuid.UUID) -> CustomerInfo:
    customer = await session.get(Customer, customer_id)
    partner = await session.get(Partner, customer.partner_id) if customer.partner_id else None
    return CustomerInfo(customer.id, customer.name, customer.external_id, partner.name if partner else None)


async def collect(session: AsyncSession, customer_id: uuid.UUID, now: datetime) -> list[Record]:
    """Current state of every publishable record of the customer (digest last)."""
    aliases: dict[uuid.UUID, list[Alias]] = defaultdict(list)
    for a in (await session.scalars(select(Alias).where(Alias.customer_id == customer_id))).all():
        aliases[a.entity_id].append(a)
    names: dict[uuid.UUID, str] = {}
    entities: dict[str, dict[uuid.UUID, Any]] = {}
    for etype, model in ENTITY_MODELS.items():
        rows = (await session.scalars(select(model).where(model.customer_id == customer_id))).all()
        entities[etype] = {e.id: e for e in rows}
        names.update({e.id: e.display_name for e in rows})

    def alias_keys(entity_id) -> list[str]:
        return [a.value_norm for a in aliases.get(entity_id, [])] + [names.get(entity_id, "")]

    records: list[Record] = []
    labels = (await session.scalars(select(EntityLabel).where(EntityLabel.customer_id == customer_id))).all()
    for lab in labels:
        entity = entities.get(lab.entity_type, {}).get(lab.entity_id)
        if entity is not None:
            records.append(_entity_record(lab, entity, aliases.get(entity.id, []), alias_keys(entity.id)))

    rules = (await session.scalars(select(AccessRule).where(AccessRule.customer_id == customer_id,
                                                            AccessRule.deleted.is_(False)))).all()
    for rule in rules:
        state = _window_state(rule.valid_from, rule.valid_until, now)
        if state == "expired" and rule.valid_until < now - RETAIN_ENDED:
            continue
        records.append(_rule_record(rule, state, names, alias_keys))

    items = (await session.scalars(select(ContextItem).where(ContextItem.customer_id == customer_id))).all()
    for item in items:
        state = context_state(item, now)
        ended = item.updated_at if state == "closed" else item.valid_until
        if state in ("closed", "expired") and ended and ended < now - RETAIN_ENDED:
            continue
        records.append(_context_record(item, state, alias_keys))

    for addr in (await session.scalars(select(KnownAddress).where(KnownAddress.customer_id == customer_id))).all():
        records.append(_address_record(addr))

    records += await _profiles(session, customer_id, now, names, alias_keys)

    # BloodHound diffs (source + snapshot) and audit-log changes (neither)
    changes = (await session.execute(
        select(PostureChange, CustomerSource.kind, PostureSnapshot.complete)
        .outerjoin(CustomerSource, CustomerSource.id == PostureChange.source_id)
        .outerjoin(PostureSnapshot, PostureSnapshot.id == PostureChange.snapshot_id)
        .where(PostureChange.customer_id == customer_id, PostureChange.detected_at >= now - RETAIN_ENDED,
               PostureChange.publish.is_(True)))).all()
    for change, source_kind, complete in changes:
        records.append(_posture_record(change, source_kind or change.origin, True if complete is None else complete,
                                       alias_keys))

    records.append(_digest(records))
    return records


def _entity_record(lab: EntityLabel, entity, entity_aliases: list[Alias], keys: list[str]) -> Record:
    etype, name = lab.entity_type, entity.display_name
    by_type: dict[str, list[str]] = defaultdict(list)
    for a in entity_aliases:
        by_type[a.alias_type].append(a.value_norm)
    crit = v.effective_criticality(lab.criticality, lab.identity_type)
    f: dict[str, Any] = {"type": etype, "value": name, "criticality": crit, "notes": lab.notes,
                         "match_keys": _keys(keys), "updated_at": _iso(lab.updated_at), "updated_by": lab.updated_by,
                         "created_at": _iso(lab.created_at)}
    ecs: dict[str, Any] = {}
    owner = lab.business_owner or lab.technical_owner
    owner_text = f" Owner: {owner}." if owner else ""
    if etype == "host":
        f.update(subtype=lab.asset_role, asset_role=lab.asset_role, sensitivity=lab.sensitivity or [])
        role = _h(lab.asset_role) or "host"
        summary = f"{name}: {crit} {role}"
        parts = [f"{name} is a {crit}-criticality {role}.", _criticality_guidance(crit)]
        if lab.asset_role == "scanner":
            parts.append("It is a scanner: scanning activity from it is expected.")
        if lab.sensitivity:
            parts.append(f"Holds sensitive data: {', '.join(_h(s) for s in lab.sensitivity)}.")
        ecs["related"] = {"hosts": _keys(by_type.get("fqdn"), by_type.get("hostname")) or [name.lower()]}
        if by_type.get("ip"):
            ecs["related"]["ip"] = by_type["ip"]
    elif etype == "identity":
        f.update(subtype=lab.identity_type, identity_type=lab.identity_type)
        kind = _h(lab.identity_type) or "known user"
        summary = f"{name}: {kind} ({crit})"
        parts = [f"{name} is a {kind} (criticality {crit}).", _IDENTITY_GUIDANCE.get(lab.identity_type or "", ""),
                 _criticality_guidance(crit) if crit in ("tier0", "critical") else ""]
        ecs = {"related": {"user": _keys(by_type.get("sam"), by_type.get("upn"), by_type.get("domain_sam"))
                           or [name.lower()]}}
    else:
        f.update(subtype=lab.trust, trust=lab.trust, sensitivity=lab.sensitivity or [])
        trust = _h(lab.trust) or "known"
        summary = f"{name}: {trust} application"
        parts = [f"{name} is an application ({trust}).", _TRUST_GUIDANCE.get(lab.trust or "", ""),
                 _criticality_guidance(crit)]
        # no ECS field for an application name: it stays in masterblaster.context (value / match_keys) only
    if lab.department:
        parts.append(f"Department: {lab.department}.")
    f["summary"] = summary
    f["guidance"] = " ".join(p for p in parts if p) + owner_text
    return Record(f"{etype}:{lab.entity_id}", etype, "active", f, ecs)


def _rule_record(rule: AccessRule, state: str, names: dict, alias_keys) -> Record:
    def side(kind: str, value: str) -> tuple[str, list[str]]:
        if kind in ENTITY_MODELS or kind == "identity":
            ident = uuid.UUID(value)
            return names.get(ident, value), alias_keys(ident)
        return f"any {_h(value)}" if kind in ("identity_type", "asset_role") else (
            f"{value}-criticality assets" if kind == "criticality" else f"group {value}"), [value]

    who, who_keys = side(rule.who_kind, rule.who_value)
    target, target_keys = side(rule.target_kind, rule.target_value)
    how = f" via {', '.join(_h(h) for h in rule.how)}" if rule.how else ""
    window = _window(rule.valid_from, rule.valid_until)
    summary = f"expected: {who} -> {target}{how}"
    lead = {"active": "Expected access", "scheduled": "Scheduled expected access", "expired": "No longer expected"}
    guidance = f"{lead[state]}: {who} may access {target}{how}{window}. Reason: {rule.reason}"
    if state == "active":
        guidance += " Access matching this rule is explained by it; access outside it is not."
    f = {"type": "access_rule", "subtype": f"{rule.who_kind}>{rule.target_kind}", "value": f"{who} -> {target}",
         "summary": summary, "guidance": guidance, "notes": rule.reason, "match_keys": _keys(who_keys, target_keys),
         "valid_from": _iso(rule.valid_from), "valid_until": _iso(rule.valid_until), "author": rule.created_by,
         "created_at": _iso(rule.created_at), "updated_at": _iso(rule.updated_at), "updated_by": rule.updated_by,
         "expected": state == "active", "expected_reason": rule.reason}
    if rule.who_kind == "identity_type":
        f["identity_type"] = rule.who_value
    if rule.target_kind == "asset_role":
        f["asset_role"] = rule.target_value
    if rule.target_kind == "criticality":
        f["criticality"] = rule.target_value
    return Record(f"access_rule:{rule.id}", "access_rule", state, f)


def _context_record(item: ContextItem, state: str, alias_keys) -> Record:
    who = ", ".join(e.get("name", "?") for e in item.entities) or "this customer"
    window = _window(item.valid_from, item.valid_until)
    countries = ", ".join(item.countries)
    text = {
        "maintenance_window": f"Maintenance window{window} on {who}: changes, restarts and admin activity on "
                              "these systems during it are expected.",
        "travel": f"{who} travelling to {countries}{window}: sign-ins from these countries are expected.",
        "change_project": f"Change project{window} affecting {who}: related configuration changes are expected.",
        "open_case": f"Open SIEM case {item.case_id}: link related alerts to it instead of opening new cases.",
        "general_note": f"Note: {item.title}.",
    }[item.kind]
    if state in ("expired", "closed"):
        text = f"No longer in effect ({state}). Was: {text}"
    elif state == "scheduled":
        text = f"Not started yet. {text}"
    keys = _keys(*[alias_keys(uuid.UUID(e["id"])) for e in item.entities], [item.case_id], item.countries)
    f = {"type": "context", "subtype": item.kind, "value": item.title, "summary": f"{_h(item.kind)}: {item.title}",
         "guidance": text, "notes": item.body, "match_keys": keys, "valid_from": _iso(item.valid_from),
         "valid_until": _iso(item.valid_until), "author": item.created_by, "created_at": _iso(item.created_at),
         "updated_at": _iso(item.updated_at), "updated_by": item.updated_by,
         "case_ids": [item.case_id] if item.case_id else [], "case_number": item.case_id}
    ecs: dict[str, Any] = {}
    hosts = [e["name"].lower() for e in item.entities if e["type"] == "host"]
    users = [e["name"].lower() for e in item.entities if e["type"] == "identity"]
    if hosts or users:
        ecs["related"] = {k: val for k, val in (("hosts", hosts), ("user", users)) if val}
    return Record(f"context:{item.id}", "context", state, f, ecs)


def _address_record(addr: KnownAddress) -> Record:
    meaning = {"egress": "the customer's internet egress", "vpn": "the customer's VPN range",
               "office": "a customer office network", "scanner": "a scanner: scanning traffic from it is expected",
               "other": "a known address of the customer"}[addr.kind]
    cidr = str(addr.cidr)
    label = f" ({addr.label})" if addr.label else ""
    single = cidr.split("/")[0] if cidr.endswith(("/32", "/128")) else None
    f = {"type": "known_address", "subtype": addr.kind, "value": cidr, "summary": f"{addr.kind}: {cidr}",
         "guidance": f"{cidr} is {meaning}{label}.", "notes": addr.label,
         "match_keys": _keys([cidr, single]), "created_at": _iso(addr.created_at)}
    ecs = {"related": {"ip": [single]}} if single else {}
    return Record(f"known_address:{addr.id}", "known_address", "active", f, ecs)


PROFILE_WINDOW = timedelta(days=90)


async def _profiles(session: AsyncSession, customer_id: uuid.UUID, now: datetime, names: dict,
                    alias_keys) -> list[Record]:
    """asset_profile / identity_profile: machine-derived facts + business context + the judged blast radius.
    Only stable content (roles, names, verdicts; no counts of events or timestamps) so a profile is re-sent only
    when what it says changes."""
    from masterblaster.correlate.edges import EdgeJudge, describe, excluded_account
    from masterblaster.correlate.judge import BusinessView
    from masterblaster.machine import alert_links
    from masterblaster.machine.models import HostFact, HostUserSeen, IdentityFact, IdentityRisk

    view = await BusinessView.load(session, customer_id, now)
    # identity-protection risk still open (not remediated / dismissed / confirmed safe), detected in the window:
    # carried in existing fields (impact + guidance), so the destination's parser needs no change
    risks: dict[uuid.UUID, list] = defaultdict(list)
    for k in (await session.scalars(select(IdentityRisk).where(
            IdentityRisk.customer_id == customer_id, IdentityRisk.last_seen >= now - PROFILE_WINDOW,
            IdentityRisk.state.in_(OPEN_RISK_STATES)))).all():
        risks[k.identity_id].append(k)
    judge = await EdgeJudge.load(session, view)
    edges = (await session.execute(select(HostUserSeen).where(
        HostUserSeen.customer_id == customer_id, HostUserSeen.last_seen >= now - PROFILE_WINDOW))).scalars().all()
    by_host: dict[uuid.UUID, list] = defaultdict(list)
    by_ident: dict[uuid.UUID, list] = defaultdict(list)
    for e in edges:
        ev = judge.edge(e.host_id, e.identity_id, e.account, e.logon_types)
        by_host[e.host_id].append((e, ev))
        by_ident[e.identity_id].append((e, ev))
    out: list[Record] = []
    days = PROFILE_WINDOW.days
    # linked SIEM alerts (alert_links.py): open ones count in blast radius; closed / rejected ones are history
    open_alerts = await alert_links.entity_alerts(session, customer_id, open_only=True)

    def alert_part(eid: uuid.UUID, reached: list[tuple[uuid.UUID, str]], noun: str) -> tuple[list[str], str]:
        """Impact entries (meaning: they re-send the profile) and a sentence for the entity's own open alerts and
        the open alerts of what it reaches (an identity's hosts, a host's accounts)."""
        own = open_alerts.get(eid, [])
        near = sorted({label for rid, label in reached if open_alerts.get(rid)})
        impact = (["alerts:open"] if own else []) + (
            ["alerts:open_high"] if any((a["urgency"] or 0) >= alert_links.HIGH_URGENCY for a in own) else []) + (
            ["alerts:open_in_reach"] if near else [])
        text = ""
        if own:
            top = max(own, key=lambda a: a["urgency"] or 0)
            text += (f" {len(own)} open SIEM alert{'s' if len(own) != 1 else ''} involve this {noun[1]} (highest "
                     f"urgency {top['urgency']}: {top['rule'] or top['title']}).")
        if near:
            text += (f" {len(near)} {noun[0]}{'s' if len(near) != 1 else ''} it reaches "
                     f"{'have' if len(near) != 1 else 'has'} open alerts: {', '.join(near[:10])}.")
        return impact, text

    def blast(rows, label) -> dict[str, Any]:
        counted = [(name, ev) for name, ev, _ in rows if not ev.excluded]
        unexpected = sorted({name for name, ev in counted if not ev.verdict.expected})
        return {"window_days": days, "count": len(counted), "excluded_count": len(rows) - len(counted),
                "unexpected_count": len(unexpected), "unexpected": unexpected[:200],
                "items": sorted(item for _, _, item in rows)[:200],
                "summary": f"{len(counted)} {label}{'s' if len(counted) != 1 else ''} in {days} days"
                           + (f", {len(unexpected)} not covered by business context" if unexpected else "")}

    for f in (await session.scalars(select(HostFact).where(HostFact.customer_id == customer_id))).all():
        name = names.get(f.host_id)
        if not name:
            continue
        rows = [(e.account, ev, describe(e.account, e.logon_types, ev)) for e, ev in by_host.get(f.host_id, [])]
        b = blast(rows, "account")
        crit = view.criticality(f.host_id)
        role = (f.derived_role or "unknown").replace("_", " ")
        text = f"{name} is observed as {role}, exposure {f.exposure}; business criticality {crit}."
        if b["unexpected"]:
            text += (f" Logons not covered by business context: {', '.join(b['unexpected'][:10])}"
                     f"{' and more' if len(b['unexpected']) > 10 else ''}. Verify them before trusting this host.")
        alerts_impact, alerts_text = alert_part(
            f.host_id, [(e.identity_id, e.account) for e, _ in by_host.get(f.host_id, [])], ("account", "host"))
        text += alerts_text
        fields = {"type": "asset_profile", "subtype": f.derived_role, "value": name,
                  "summary": f"{name}: {role}, {f.exposure}, {b['summary']}", "guidance": text,
                  "criticality": crit, "asset_role": view.asset_role(f.host_id),
                  "match_keys": _keys(alias_keys(f.host_id)), "impact": [f"object:{crit}"] + [
                      f"importance:{c}" for c in (f.importance_components or [])] + alerts_impact,
                  "observed": {"role": f.derived_role, "exposure": f.exposure,
                               "importance": list(f.importance_components or []), "summary": f.summary},
                  "blast": b}
        out.append(Record(f"asset_profile:{f.host_id}", "asset_profile", "active", fields,
                          {"related": {"hosts": [name.lower()]}}, PROFILE_VOLATILE))

    for f in (await session.scalars(select(IdentityFact).where(IdentityFact.customer_id == customer_id))).all():
        name = names.get(f.identity_id)
        if not name or excluded_account(name):
            continue
        rows = [(names.get(e.host_id, str(e.host_id)), ev, describe(names.get(e.host_id, str(e.host_id)),
                                                                     e.logon_types, ev))
                for e, ev in by_ident.get(f.identity_id, [])]
        b = blast(rows, "host")
        itype = view.identity_type(f.identity_id)
        crit = view.criticality(f.identity_id)
        text = f"{name}: {'privileged' if f.privileged else 'not privileged'}"
        text += f", {itype.replace('_', ' ')}" if itype else ""
        text += f"; business criticality {crit}. Reaches {b['summary']}."
        if b["unexpected"]:
            text += f" Not covered by business context: {', '.join(b['unexpected'][:10])}."
        open_risks = sorted(risks.get(f.identity_id, []), key=lambda k: k.risk_type)
        risk_level = max((k.level for k in open_risks), key=lambda lv: RISK_RANK.get(lv, 0), default=None)
        if open_risks:
            text += (" Identity protection flags this identity at risk: "
                     + ", ".join(f"{k.risk_type} ({k.level or 'unknown'}, {k.state})" for k in open_risks) + ".")
        alerts_impact, alerts_text = alert_part(
            f.identity_id,
            [(e.host_id, names.get(e.host_id, str(e.host_id))) for e, _ in by_ident.get(f.identity_id, [])],
            ("host", "identity"))
        text += alerts_text
        fields = {"type": "identity_profile", "subtype": itype, "value": name, "identity_type": itype,
                  "summary": f"{name}: {b['summary']}", "guidance": text, "criticality": crit,
                  "match_keys": _keys(alias_keys(f.identity_id)),
                  "impact": [f"subject:{crit}"] + ([f"subject:{itype}"] if itype else [])
                  + ([f"identity_risk:{risk_level or 'unknown'}"] if open_risks else [])
                  + [f"identity_risk_type:{k.risk_type}" for k in open_risks]    # a new kind re-sends the profile
                  + alerts_impact,
                  "observed": {"privileged": f.privileged, "summary": f.summary}, "blast": b}
        out.append(Record(f"identity_profile:{f.identity_id}", "identity_profile", "active", fields,
                          {"related": {"user": [name.lower()]}}, PROFILE_VOLATILE))
    return out


def _posture_record(c: PostureChange, source_kind: str, complete: bool, alias_keys) -> Record:
    """Published once, when first detected (docs/POSTURE_CHANGES.md); SIEM rules match on the precomputed fields."""
    keys = [c.subject, c.object]
    for entity_id in (c.subject_entity_id, c.object_entity_id):
        if entity_id:
            keys += alias_keys(entity_id)
    change = {"kind": c.kind, "subject": c.subject, "object": c.object, "source": source_kind,
              "first_detected": _iso(c.detected_at), "collection_complete": complete}
    if c.before:
        change["before"] = c.before
    if c.after:
        change["after"] = c.after
    f = {"type": "posture_change", "subtype": c.kind, "value": f"{c.subject} -> {c.object}" if c.object else c.subject,
         "summary": f"{c.kind.replace('_', ' ')}: {c.subject}" + (f" -> {c.object}" if c.object else ""),
         "guidance": c.guidance, "match_keys": _keys(keys), "expected": c.expected,
         "expected_reason": c.expected_reason, "impact": c.impact, "severity_hint": c.severity_hint,
         "created_at": _iso(c.detected_at), "change": change}
    ecs: dict[str, Any] = {}
    names = [n.lower() for n in (c.subject, c.object) if n]
    if names:
        ecs["related"] = {"user": [n for n in names if "@" in n or "\\" in n],
                          "hosts": [n for n in names if "." in n and "@" not in n]}
        ecs["related"] = {k: val for k, val in ecs["related"].items() if val}
    return Record(f"posture_change:{c.id}", "posture_change", "active", f, ecs)


def _digest(records: list[Record]) -> Record:
    """One compact per-customer summary (the v1 digest fields): what an analyst or agent wants at a glance."""
    d: dict[str, list[str]] = defaultdict(list)
    for r in records:
        f = r.fields
        if r.type == "application" and f.get("trust") == "approved":
            d["whitelist"].append(f["value"])
        elif r.type == "application" and f.get("trust") == "prohibited":
            d["blacklist"].append(f["value"])
        elif r.type == "identity":
            bucket = {"it_admin": "it_users", "executive_vip": "executives"}.get(f.get("identity_type") or "", "users")
            d[bucket].append(f["value"])
        elif r.type == "host":
            bucket = "scanners" if f.get("asset_role") == "scanner" else "systems"
            d[bucket].append(f"{f['value']} ({f['criticality']})")
        elif r.type == "known_address" and f.get("subtype") == "scanner":
            d["scanners"].append(f["value"])
        elif r.type == "context" and r.state == "active":
            if f["subtype"] == "open_case":
                d["open_cases"].append(f.get("case_number") or f["value"])
            else:
                d["important"].append(f["value"])
    digest = {k: sorted(set(val))[:500] for k, val in d.items()}
    counts = ", ".join(f"{len(val)} {k.replace('_', ' ')}" for k, val in sorted(digest.items()))
    f = {"type": "digest", "value": "digest", "summary": f"digest: {counts or 'empty'}",
         "guidance": "Summary of this customer's business context. Look up individual records by match_keys "
                     "for details.", "digest": digest}
    return Record("digest", "digest", "active", f)


# --- events --------------------------------------------------------------------------------------------------------


def _nest(flat: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in flat.items():
        node = out
        parts = key.split(".")
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = value
    return out


def to_event(rec: Record | None, customer: CustomerInfo, *, version: int, sync_type: str, now: datetime,
             snapshot: tuple[str, int, int] | None = None, revoke_of: dict[str, Any] | None = None) -> dict[str, Any]:
    """A full-state event. ``revoke_of``: the last event sent for a record that no longer exists."""
    if revoke_of is not None:
        ctx = dict(revoke_of.get("masterblaster", {}).get("context", {}))
        ctx.update(state="revoked", is_active=False, guidance="Revoked: this context no longer applies.",
                   summary=f"revoked: {ctx.get('summary', ctx.get('record_id', ''))}")
        ctx.pop("digest", None)
        ecs = {k: val for k, val in revoke_of.items() if k not in ("masterblaster", "@timestamp", "event", "message")}
        action = "revoke"
    else:
        ctx = {k: val for k, val in rec.fields.items() if val not in (None, "", [])}
        ctx.update(record_id=rec.record_id, state=rec.state, is_active=rec.state == "active")
        if "digest" in ctx:                                   # digest.* sub-fields
            ctx.update({f"digest.{k}": val for k, val in ctx.pop("digest").items()})
        for group in ("change", "observed", "blast"):        # nested sub-fields (posture changes, profiles)
            if group in ctx:
                ctx.update({f"{group}.{k}": val for k, val in ctx.pop(group).items() if val not in (None, "", [])})
        ecs = json.loads(json.dumps(rec.ecs))
        action = "posture_change_detected" if rec.type == "posture_change" else sync_type
    ctx.update(schema_version=SCHEMA_VERSION, version=version, sync_type=sync_type, customer_id=str(customer.id),
               client=customer.name)
    if customer.partner:
        ctx["partner"] = customer.partner
    if snapshot:
        ctx.update(snapshot_id=snapshot[0], snapshot_seq=snapshot[1], snapshot_total=snapshot[2])
    else:
        for k in ("snapshot_id", "snapshot_seq", "snapshot_total"):
            ctx.pop(k, None)
    event = {"@timestamp": _iso(now), "message": ctx.get("summary", ctx["record_id"]),
             "event": {"kind": "enrichment", "dataset": DATASET, "action": action},
             "organization": {"name": customer.name, "id": customer.external_id}, **ecs}
    event["masterblaster"] = {"context": _nest(ctx)}
    return event


def marker_event(customer: CustomerInfo, *, version: int, now: datetime, snapshot_id: str, total: int) -> dict[str,
                                                                                                               Any]:
    """Last event of a snapshot: tells readers the snapshot is complete and how many events it holds."""
    ctx = {"record_id": f"snapshot_marker:{snapshot_id}", "type": "snapshot_marker", "state": "active",
           "is_active": True, "summary": f"snapshot {snapshot_id} complete ({total} events)",
           "schema_version": SCHEMA_VERSION, "version": version, "sync_type": "snapshot",
           "customer_id": str(customer.id), "client": customer.name, "snapshot_id": snapshot_id,
           "snapshot_seq": total, "snapshot_total": total}
    if customer.partner:
        ctx["partner"] = customer.partner
    return {"@timestamp": _iso(now), "message": ctx["summary"],
            "event": {"kind": "enrichment", "dataset": DATASET, "action": "snapshot_marker"},
            "organization": {"name": customer.name, "id": customer.external_id},
            "masterblaster": {"context": _nest(ctx)}}


def flat_keys(event: dict[str, Any], prefix: str = "") -> set[str]:
    """Dotted leaf keys of an event (tests compare them with fields.yml)."""
    out: set[str] = set()
    for k, val in event.items():
        key = f"{prefix}{k}"
        if isinstance(val, dict) and val and key not in (f"{NS}.change.before", f"{NS}.change.after"):
            out |= flat_keys(val, key + ".")
        else:
            out.add(key)
    return out
