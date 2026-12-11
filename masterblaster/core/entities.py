"""Entity resolution: hosts, identities, applications and their aliases; persons; known addresses.

The same thing appears in telemetry in many forms (``FS01``, ``fs01.corp.local``, ``10.0.0.5``; ``CORP\\jdoe``,
``jdoe@corp.com``; ``AnyDesk``, ``anydesk.exe``, ``C:\\Program Files\\AnyDesk\\AnyDesk.exe``). ``aliases_for`` turns
one value into every normalised alias; ``resolve`` finds an entity from any form; ``upsert`` creates or extends one.

An alias value belongs to exactly one entity per customer (unique constraint). A conflicting alias is reported back,
never silently re-pointed. All functions run inside a ``scoped_session``: row-level security limits them to the
session's customers.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass, field

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .audit import Actor, record
from .models import Alias, Application, Host, Identity, KnownAddress, Person

ENTITY_MODELS = {"host": Host, "identity": Identity, "application": Application}
_SID = re.compile(r"^s-1-\d+(-\d+)+$", re.I)
_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.I)
# alias types in the order a lookup should trust them (most specific first)
LOOKUP_ORDER = {
    "host": ("sensor_id", "ip", "fqdn", "hostname"),
    "identity": ("sid", "object_id", "upn", "domain_sam", "sam"),
    "application": ("hash", "path", "process_name", "app_name"),
}


@dataclass(frozen=True)
class AliasValue:
    alias_type: str
    value_norm: str
    value_raw: str


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def aliases_for(entity_type: str, value: str) -> list[AliasValue]:
    raw = (value or "").strip()
    v = raw.lower().rstrip(".")
    if not v:
        return []
    out: list[AliasValue] = []

    def add(t: str, n: str) -> None:
        if n and all(not (a.alias_type == t and a.value_norm == n) for a in out):
            out.append(AliasValue(t, n, raw))

    if entity_type == "host":
        if _is_ip(v):
            add("ip", str(ipaddress.ip_address(v)))
        elif "." in v:
            add("fqdn", v)
            add("hostname", v.split(".", 1)[0])
        else:
            add("hostname", v)
    elif entity_type == "identity":
        if _SID.match(v):
            add("sid", v.upper())
        elif _GUID.match(v):
            add("object_id", v)
        elif "\\" in v:
            domain, _, user = v.partition("\\")
            add("domain_sam", f"{domain}\\{user}")
            add("sam", user)
        elif "@" in v:
            add("upn", v)
        else:
            add("sam", v)
    elif entity_type == "application":
        if _HASH.match(v):
            add("hash", v)
        elif "\\" in v or "/" in v:
            add("path", v)
            exe = re.split(r"[\\/]", v)[-1]
            add("process_name", exe)
            add("app_name", exe[:-4] if exe.endswith(".exe") else exe)
        else:
            name = v[:-4] if v.endswith(".exe") else v
            add("app_name", name)
            if " " not in name:
                add("process_name", f"{name}.exe")
    else:
        raise ValueError(f"unknown entity type {entity_type!r}")
    return out


WEAK_TYPES = {"hostname", "sam", "app_name", "process_name"}
CANONICAL_PREFERENCE = {
    "host": ("fqdn", "hostname", "ip", "sensor_id"),
    "identity": ("upn", "domain_sam", "sid", "object_id", "sam"),
    "application": ("app_name", "process_name", "path", "hash"),
}


def canonical_candidates(entity_type: str, aliases: list[AliasValue]) -> list[str]:
    by_type = {a.alias_type: a.value_norm for a in aliases}
    return [by_type[t] for t in CANONICAL_PREFERENCE[entity_type] if t in by_type]


def canonical_for(entity_type: str, aliases: list[AliasValue]) -> str:
    candidates = canonical_candidates(entity_type, aliases)
    if not candidates:
        raise ValueError("no usable alias")
    return candidates[0]


async def _match(session: AsyncSession, customer_id: uuid.UUID, entity_type: str,
                 aliases: list[AliasValue]) -> Host | Identity | Application | None:
    order = LOOKUP_ORDER[entity_type]
    for a in sorted(aliases, key=lambda x: order.index(x.alias_type)):
        row = await session.scalar(select(Alias).where(
            Alias.customer_id == customer_id, Alias.entity_type == entity_type,
            Alias.alias_type == a.alias_type, Alias.value_norm == a.value_norm))
        if row is not None:
            return await session.get(ENTITY_MODELS[entity_type], row.entity_id)
    return None


async def _free_canonical(session: AsyncSession, customer_id: uuid.UUID, entity_type: str,
                          aliases: list[AliasValue]) -> str:
    """Most readable canonical name that is not already used in this customer."""
    model = ENTITY_MODELS[entity_type]
    column = model.canonical_id if entity_type == "identity" else model.canonical_name
    for candidate in canonical_candidates(entity_type, aliases):
        taken = await session.scalar(select(model.id).where(model.customer_id == customer_id, column == candidate))
        if taken is None:
            return candidate
    raise ValueError(f"every canonical form of this {entity_type} is already used in the customer")


@dataclass
class Resolution:
    known: bool
    entity_type: str
    entity: Host | Identity | Application | None = None
    matched_on: str | None = None          # alias type that matched, echoed back to callers
    matched_value: str | None = None


@dataclass
class UpsertResult:
    entity: Host | Identity | Application
    created: bool
    added_aliases: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)     # alias already belongs to another entity


async def resolve(session: AsyncSession, customer_id: uuid.UUID, entity_type: str, value: str) -> Resolution:
    """Find an entity from any form of identifier. Never raises for unknown values (``known=False``)."""
    candidates = aliases_for(entity_type, value)
    order = LOOKUP_ORDER[entity_type]
    for alias in sorted(candidates, key=lambda a: order.index(a.alias_type)):
        row = await session.scalar(select(Alias).where(
            Alias.customer_id == customer_id, Alias.entity_type == entity_type,
            Alias.alias_type == alias.alias_type, Alias.value_norm == alias.value_norm))
        if row is not None:
            entity = await session.get(ENTITY_MODELS[entity_type], row.entity_id)
            return Resolution(True, entity_type, entity, alias.alias_type, alias.value_norm)
    if entity_type == "host" and (value or "").strip():          # an EDR agent id cannot be recognised by shape
        row = await session.scalar(select(Alias).where(
            Alias.customer_id == customer_id, Alias.entity_type == "host", Alias.alias_type == "sensor_id",
            Alias.value_norm == value.strip().lower()))
        if row is not None:
            entity = await session.get(Host, row.entity_id)
            return Resolution(True, "host", entity, "sensor_id", row.value_norm)
    return Resolution(False, entity_type)


async def upsert(session: AsyncSession, actor: Actor, customer_id: uuid.UUID, entity_type: str, value: str, *,
                 display_name: str | None = None, extra_values: list[str] | None = None,
                 typed_aliases: list[tuple[str, str]] | None = None) -> UpsertResult:
    """Create the entity if no alias matches, otherwise extend it with any new aliases.

    ``typed_aliases``: identifiers whose type cannot be inferred from the text (e.g. ``("sensor_id", "agent-42")``).
    ``value`` may be empty when typed aliases identify the entity.
    """
    aliases = aliases_for(entity_type, value) if (value or "").strip() else []
    for alias_type, raw in typed_aliases or []:
        if (raw or "").strip():
            norm = raw.strip().lower()
            if all(not (a.alias_type == alias_type and a.value_norm == norm) for a in aliases):
                aliases.append(AliasValue(alias_type, norm, raw.strip()))
    for extra in extra_values or []:
        aliases += [a for a in aliases_for(entity_type, extra) if a not in aliases]
    if not aliases:
        raise ValueError(f"empty {entity_type} identifier")

    # Weak forms (bare username, short hostname, app/process name) only identify an entity when the input has
    # nothing stronger; otherwise CORP\jdoe and OTHER\jdoe (or fs01.a.local and fs01.b.local) would be merged.
    strong = [a for a in aliases if a.alias_type not in WEAK_TYPES]
    entity = await _match(session, customer_id, entity_type, strong or aliases)

    model = ENTITY_MODELS[entity_type]
    created = False
    if entity is None:
        canon = await _free_canonical(session, customer_id, entity_type, aliases)
        kwargs = {"customer_id": customer_id,
                  "display_name": display_name or (value or "").strip() or aliases[0].value_raw}
        kwargs["canonical_id" if entity_type == "identity" else "canonical_name"] = canon
        entity = model(**kwargs)
        session.add(entity)
        await session.flush()
        created = True

    result = UpsertResult(entity, created)
    for a in aliases:
        owner = await session.scalar(select(Alias).where(
            Alias.customer_id == customer_id, Alias.alias_type == a.alias_type, Alias.value_norm == a.value_norm))
        if owner is None:
            session.add(Alias(customer_id=customer_id, entity_type=entity_type, entity_id=entity.id,
                              alias_type=a.alias_type, value_norm=a.value_norm, value_raw=a.value_raw))
            result.added_aliases.append(f"{a.alias_type}:{a.value_norm}")
        elif owner.entity_id != entity.id:
            result.conflicts.append(f"{a.alias_type}:{a.value_norm}")
    await session.flush()
    if created or result.added_aliases:
        record(session, actor, "create" if created else "add_aliases", entity_type, entity.id, customer_id=customer_id,
               after={"display_name": entity.display_name, "aliases": result.added_aliases,
                      "conflicts": result.conflicts})
    return result


async def aliases_of(session: AsyncSession, entity_type: str, entity_id: uuid.UUID) -> list[Alias]:
    return list((await session.scalars(select(Alias).where(
        Alias.entity_type == entity_type, Alias.entity_id == entity_id).order_by(Alias.alias_type))).all())


# --- persons


async def link_person(session: AsyncSession, actor: Actor, identities: list[Identity],
                      display_name: str | None = None) -> Person:
    """Link identities of the same human. All identities must be in the same customer."""
    customers = {i.customer_id for i in identities}
    if len(customers) != 1:
        raise ValueError("a person links identities of one customer only")
    customer_id = customers.pop()
    person_id = next((i.person_id for i in identities if i.person_id), None)
    person = await session.get(Person, person_id) if person_id else None
    if person is None:
        person = Person(customer_id=customer_id, display_name=display_name or identities[0].display_name)
        session.add(person)
        await session.flush()
    for ident in identities:
        ident.person_id = person.id
    record(session, actor, "link_person", "person", person.id, customer_id=customer_id,
           after={"identities": [str(i.id) for i in identities]})
    return person


# --- known addresses


async def add_known_address(session: AsyncSession, actor: Actor, customer_id: uuid.UUID, cidr: str, kind: str,
                            label: str | None = None) -> KnownAddress:
    network = str(ipaddress.ip_network(cidr.strip(), strict=False))
    addr = KnownAddress(customer_id=customer_id, cidr=network, kind=kind, label=label)
    session.add(addr)
    await session.flush()
    record(session, actor, "create", "known_address", addr.id, customer_id=customer_id,
           after={"cidr": network, "kind": kind, "label": label})
    return addr


async def match_address(session: AsyncSession, customer_id: uuid.UUID, ip: str) -> list[KnownAddress]:
    """Known ranges containing this IP (most specific first)."""
    ipaddress.ip_address(ip)   # validate before it reaches SQL
    rows = await session.scalars(
        select(KnownAddress)
        .where(KnownAddress.customer_id == customer_id, text("known_address.cidr >>= CAST(:ip AS inet)"))
        .order_by(text("masklen(known_address.cidr) DESC")),
        {"ip": ip})
    return list(rows.all())
