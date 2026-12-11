"""Seed a customer's Business Context (labels, applications, expected access, time-bound context) from
dev/dummydata/scenario.json (git-ignored), and optionally collect its recent telemetry first so hosts and accounts
also carry machine-derived ("Observed") facts. Writes only to the local MasterBlaster database; the telemetry
collection READS the SIEM. Re-runnable: entities are upserted, rules and context items are skipped when present.

    docker compose run --rm -T -v "$PWD/dev:/dev-tools" api python /dev-tools/dummydata/seed_context.py \
        [--collect-days 7] [--fill] [--as soc-admin@example.com]

``--fill`` also labels every host and person nobody curated yet (department, type, owner), deterministically: from
their BloodHound groups where known, the scenario's department mix otherwise. It never overwrites a label.
"""
import argparse
import asyncio
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select

from masterblaster.business import services
from masterblaster.business.models import EntityLabel
from masterblaster.core.access import context_for
from masterblaster.core.config import load_settings
from masterblaster.core.db import make_engine, scoped_session
from masterblaster.core.entities import resolve
from masterblaster.core.models import AppUser, Host, Identity, Scope, Tenant
from masterblaster.core.secrets import SecretBox
from masterblaster.core.tenancy import connector_for
from masterblaster.machine.collect import collect_scope
from masterblaster.machine.models import HostUserSeen
from masterblaster.sources.models import PostureFact

SCENARIO = Path(__file__).parent / "scenario.json"


def _stable(text: str) -> int:
    return int(hashlib.sha256(text.encode()).hexdigest()[:8], 16)


def person_name(display: str) -> str:
    if "@" not in display and "\\" not in display and " " in display.strip():
        return display.strip()                             # already a real name (from the identity provider)
    local = display.split("@", 1)[0].split("\\")[-1]
    return " ".join(p.capitalize() for p in re.split(r"[._]", local) if p)


async def fill(s, ctx, scope_id, rules: dict, curated: set) -> None:
    """Label every unlabelled identity and host of the customer (never overwrites)."""
    labelled = set((await s.scalars(select(EntityLabel.entity_id).where(EntityLabel.scope_id == scope_id))).all())
    people = [i for i in (await s.scalars(select(Identity).where(Identity.scope_id == scope_id)
                                          .order_by(Identity.display_name))).all()]
    hosts = [h for h in (await s.scalars(select(Host).where(Host.scope_id == scope_id)
                                         .order_by(Host.display_name))).all()]
    groups: dict = {}
    flags: dict = {}
    for eid, kind, obj in (await s.execute(select(PostureFact.subject_entity_id, PostureFact.kind,
                                                  PostureFact.object_key).where(
            PostureFact.scope_id == scope_id, PostureFact.present.is_(True), PostureFact.subject_entity_id.is_not(None),
            PostureFact.kind.in_(("member_of", "group_member", "entra_group_member", "flag"))))).all():
        (flags if kind == "flag" else groups).setdefault(eid, set()).add(obj.split("@", 1)[0].upper())
    wheel = [d for d, n in rules["departments"] for _ in range(n)]
    dept_of: dict = {}
    for p in people:
        if p.id in labelled:
            continue
        if p.display_name.lower().startswith(("svc", "sql", "gmsa")):
            dept_of[p.id] = ("IT", "service_account")
            continue
        found = None
        for r in rules["group_rules"]:
            if any(re.match(r["match"], g) for g in groups.get(p.id, ())):
                found = (r["department"], r.get("identity_type") or "standard_user")
                break
        dept_of[p.id] = found or (wheel[_stable(p.display_name) % len(wheel)], "standard_user")
    heads = dict(rules["heads"])
    for p in people:                       # first person of each department leads it (unless the scenario says)
        if p.id in dept_of and dept_of[p.id][0] not in heads:
            heads[dept_of[p.id][0]] = f"{person_name(p.display_name)} (head of {dept_of[p.id][0]})"
    sensitive = rules["sensitive_departments"]
    for p in people:
        if p.id not in dept_of:
            continue
        dept, itype = dept_of[p.id]
        changes = {"department": dept, "identity_type": itype, "business_owner": heads.get(dept)}
        if dept in sensitive and itype == "standard_user":
            changes["criticality"] = "high"
        await services.set_labels(s, ctx, "identity", p.id, changes, reason="dummy-data fill")
    # laptop owner: the person telemetry sees on it most (sign-ins from it, processes run on it); hosts with no
    # observation get a stable pairing. A laptop follows its owner's department. Curated hosts are never touched;
    # owners the fill guessed earlier are corrected once telemetry shows who really uses the laptop.
    labels = {lab.entity_id: lab for lab in (await s.scalars(select(EntityLabel).where(
        EntityLabel.scope_id == scope_id))).all()}
    dept_any = {p.id: (dept_of.get(p.id) or (getattr(labels.get(p.id), "department", None), None))[0]
                for p in people}
    observed: dict = {}
    for host_id, ident, count in (await s.execute(select(HostUserSeen.host_id, HostUserSeen.identity_id,
                                                         HostUserSeen.event_count).where(
            HostUserSeen.scope_id == scope_id))).all():
        if count > observed.get(host_id, (None, -1))[1]:
            observed[host_id] = (ident, count)
    by_id = {p.id: p for p in people}
    users = [p for p in people if p.id in dept_of and dept_of[p.id][1] != "service_account"]
    users.sort(key=lambda p: _stable("owner" + p.display_name))
    n = fixed = 0
    for h in hosts:
        lab = labels.get(h.id)
        guessed = lab is not None and lab.asset_role == "workstation" and not lab.notes and h.id not in curated
        if lab is not None and not guessed:
            continue
        if lab is None and "domain_controller" in {f.lower() for f in flags.get(h.id, ())}:
            await services.set_labels(s, ctx, "host", h.id, {"asset_role": "domain_controller", "criticality": "tier0",
                                                             "department": "IT", "technical_owner": heads.get("IT"),
                                                             "notes": "Domain controller (per BloodHound)."},
                                      reason="dummy-data fill")
            continue
        seen = by_id.get(observed.get(h.id, (None,))[0])
        if lab is not None and (seen is None or lab.business_owner == person_name(seen.display_name)):
            continue                                       # a guess with nothing better to replace it
        owner = seen or (users[n % len(users)] if users else None)
        n += lab is None
        fixed += lab is not None
        dept = dept_any.get(owner.id) or "Consulting" if owner else "Consulting"
        changes = {"asset_role": "workstation", "department": dept,
                   "business_owner": person_name(owner.display_name) if owner else None,
                   "technical_owner": heads.get("IT"), "criticality": "high" if dept in sensitive else None,
                   "sensitivity": [sensitive[dept]] if dept in sensitive else []}
        await services.set_labels(s, ctx, "host", h.id, changes, reason="dummy-data fill")
    print(f"fill: {len(dept_of)} people and {n} laptops labelled, {fixed} laptop owners corrected from telemetry; "
          f"departments {sorted({d for d, _ in dept_of.values()})}")


async def main(collect_days: int, as_email: str, do_fill: bool = False) -> None:
    data = json.loads(SCENARIO.read_text(encoding="utf-8"))
    st = load_settings()
    engine = make_engine(st.database_url)
    box = SecretBox(st.encryption_keys)
    async with scoped_session(engine, all_scopes=True) as s:
        scope = await s.scalar(select(Scope).where(Scope.name == data["customer"]))
        tenant = await s.get(Tenant, scope.tenant_id)
        user = await s.scalar(select(AppUser).where(AppUser.email == as_email))
    if scope is None or user is None:
        raise SystemExit("customer or user not found")
    ctx = await context_for(engine, user)

    if collect_days:
        connector = connector_for(tenant, box)
        connector.backfill_days = collect_days
        connector.interval_minutes = 0
        result = await collect_scope(engine, connector, scope, until=datetime.now(UTC), max_pages=10)
        print("collected:", result.records, "errors:", result.errors or "none")

    async with scoped_session(engine, scope_ids=[scope.id]) as s:
        for etype, key in (("host", "hosts"), ("identity", "identities"), ("application", "applications")):
            for item in data[key]:
                up = await services.add_entity(s, ctx, scope.id, etype, item["value"],
                                               display_name=item.get("display_name"),
                                               extra_values=item.get("extra_values"))
                await services.set_labels(s, ctx, etype, up.entity.id, item["labels"],
                                          reason="dummy-data scenario")
            print(f"{key}: {len(data[key])} labelled")

        existing = {r.reason for r in await services.list_rules(s, scope.id)}
        made = 0
        for r in data["rules"]:
            if r["reason"] not in existing:
                await services.create_rule(s, ctx, scope.id, **r)
                made += 1
        print(f"expected-access rules: {made} created, {len(data['rules']) - made} already there")

        existing = {c.title for c in await services.list_context(s, scope.id)}
        made = 0
        for c in data["context"]:
            if c["title"] not in existing:
                await services.create_context(s, ctx, scope.id, **c)
                made += 1
        print(f"time-bound context: {made} created, {len(data['context']) - made} already there")
        if do_fill:
            curated = {(await resolve(s, scope.id, "host", h["value"])).entity.id for h in data["hosts"]}
            await fill(s, ctx, scope.id, data["fill"], curated)
    for kind, a in data["alerts"].items():
        print(f"{kind}: {a['short_id']} {a['rule']} on {a['host']} / {a['user']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--collect-days", type=int, default=0)
    ap.add_argument("--as", dest="as_email", default="soc-admin@example.com")
    ap.add_argument("--fill", action="store_true", help="label every host / person not curated yet")
    args = ap.parse_args()
    asyncio.run(main(args.collect_days, args.as_email, args.fill))
