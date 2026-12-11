"""Import a business-context CSV export (clients, applications, users, systems, notes) into Business Context.

Rules (docs/BUSINESS_VOCABULARY.md, "Mapping imported data"):
- Clients in the file map to customers of one tenant by name (case-insensitive) or by an explicit mapping
  ``{client name: customer external id}``. Unmatched clients are reported and skipped.
- applications / users / systems become entities; their category becomes labels. Labels are only FILLED when
  empty: a re-import never overwrites what a partner or the SOC curated since.
- ``system`` records of category ``IP`` (and IPs in ``IVS`` records) become known addresses, not hosts.
- important notes / misc notes / case notes become time-bound context, keyed by a stable ``source_ref``.
- deleted and dismissed records are skipped.

The import runs as the SOC (no approval step: it is an administrator action) and is idempotent. ``apply=False``
(the default everywhere) runs the whole import in a transaction that is rolled back: the report is exact, nothing
is kept.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import cast, select
from sqlalchemy.dialects.postgresql import CIDR
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from masterblaster.core.audit import Actor, record
from masterblaster.core.db import scoped_session
from masterblaster.core.entities import add_known_address, upsert
from masterblaster.core.models import Customer, KnownAddress, Tenant

from . import vocabulary as v
from .models import ContextItem, EntityLabel

# Stored on every imported note as source_ref; re-imports find their earlier notes by it. Changing the value needs a
# migration that rewrites the stored refs (as 0020 does), or the next import would duplicate every earlier note.
SOURCE_REF_PREFIX = "import:"

REQUIRED_COLUMNS = {"id", "client", "type", "subtype", "value"}
_HOST = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9-]{1,63})*$")
_FILE_EXT = {"exe", "dll", "msi", "ps1", "bat", "cmd", "vbs", "js", "jar", "py", "sh", "zip", "txt", "log"}


class ImportError_(ValueError):
    """The file cannot be imported at all (wrong columns, unknown tenant)."""


@dataclass
class ImportReport:
    applied: bool
    rows: int = 0
    counts: Counter = field(default_factory=Counter)          # what was (or would be) done
    unmatched_clients: Counter = field(default_factory=Counter)
    skipped: list[str] = field(default_factory=list)          # "<record id>: why"
    conflicts: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"applied": self.applied, "rows": self.rows, "counts": dict(self.counts),
                "unmatched_clients": dict(self.unmatched_clients), "skipped": self.skipped,
                "conflicts": self.conflicts}


class _Rollback(Exception):
    pass


def read_csv(data: bytes | str) -> list[dict[str, str]]:
    text = data.decode("utf-8-sig") if isinstance(data, bytes) else data
    reader = csv.DictReader(io.StringIO(text))
    missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
    if missing:
        raise ImportError_(f"not a context export: missing column(s) {sorted(missing)}")
    return [{k: (val or "").strip() for k, val in row.items() if k} for row in reader]


def _truthy(value: str) -> bool:
    return value.strip().lower() in {"true", "1", "yes"}


def _when(value: str) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _is_ip(token: str) -> bool:
    try:
        ipaddress.ip_network(token, strict=False)
        return True
    except ValueError:
        return False


def _host_tokens(value: str) -> tuple[list[str], list[str]]:
    """(hostnames, ips) found in a system value such as ``"PIZ-DC01 / 10.0.0.5"``."""
    tokens = [t.strip(",;()[]") for t in re.split(r"[\s/|]+", value) if t.strip(",;()[]")]
    ips = [t for t in tokens if _is_ip(t)]
    hosts = [t for t in tokens if t not in ips and _HOST.match(t)
             and t.rsplit(".", 1)[-1].lower() not in _FILE_EXT]
    if len(tokens) - len(ips) > 1 and not any("." in h for h in hosts):
        hosts = []           # several plain words ("Exchange Server"): a description, not a hostname
    return hosts, ips


async def _fill_labels(session: AsyncSession, actor: Actor, customer_id, entity_type: str, entity_id,
                       values: dict[str, Any], report: ImportReport) -> None:
    label = await session.scalar(select(EntityLabel).where(EntityLabel.entity_type == entity_type,
                                                           EntityLabel.entity_id == entity_id))
    filled = {k: val for k, val in values.items() if val and not (label and getattr(label, k))}
    if not filled:
        report.counts["labels unchanged (already set)"] += 1
        return
    if label is None:
        label = EntityLabel(customer_id=customer_id, entity_type=entity_type, entity_id=entity_id, sensitivity=[],
                            version=0)
        session.add(label)
    for k, val in filled.items():
        setattr(label, k, val)
    label.version = (label.version or 0) + 1
    label.updated_at, label.updated_by = datetime.now(UTC), actor.label
    await session.flush()
    record(session, actor, "set_labels", entity_type, entity_id, customer_id=customer_id, after=filled)
    report.counts[f"{entity_type} labels filled"] += 1


async def _entity(session, actor, customer_id, entity_type, value, extra, labels, report, zid) -> None:
    res = await upsert(session, actor, customer_id, entity_type, value, extra_values=extra)
    report.counts[f"{entity_type} {'created' if res.created else 'matched'}"] += 1
    report.conflicts += [f"{zid}: {c}" for c in res.conflicts]
    await _fill_labels(session, actor, customer_id, entity_type, res.entity.id, labels, report)


async def _address(session, actor, customer_id, cidr: str, kind: str, label: str | None, report) -> None:
    network = str(ipaddress.ip_network(cidr, strict=False))
    exists = await session.scalar(select(KnownAddress.id).where(KnownAddress.customer_id == customer_id,
                                                                KnownAddress.cidr == cast(network, CIDR)))
    if exists:
        report.counts["known addresses already present"] += 1
        return
    await add_known_address(session, actor, customer_id, network, kind, label=(label or None) and label[:300])
    report.counts["known addresses created"] += 1


async def _context(session, actor, customer_id, row: dict[str, str], report) -> None:
    ref = f"{SOURCE_REF_PREFIX}{row['id']}"
    if await session.scalar(select(ContextItem.id).where(ContextItem.customer_id == customer_id,
                                                         ContextItem.source_ref == ref)):
        report.counts["context already imported"] += 1
        return
    kind = {"important_note": "general_note", "note": "general_note", "case_note": "open_case"}[row["type"]]
    start, end = _when(row.get("valid_from", "")), _when(row.get("valid_until", ""))
    if row["type"] == "note":
        start = end = None
    if start and end and end <= start:
        end = None
    first_line = row["value"].splitlines()[0] if row["value"] else "(empty note)"
    title = first_line if len(first_line) <= 120 else first_line[:117] + "..."
    body = "\n\n".join(x for x in (row["value"] if title != row["value"] else "", row.get("notes", "")) if x) or None
    if row.get("case_rule"):
        body = ((body + "\n\n") if body else "") + f"Rule: {row['case_rule']}"
    closed = row["type"] == "case_note" and "is_active" in row and not _truthy(row["is_active"])
    item = ContextItem(customer_id=customer_id, kind=kind, title=title, body=body, valid_from=start, valid_until=end,
                       entities=[], countries=[], case_id=row.get("case_number") or None, closed=closed,
                       source_ref=ref, created_by=row.get("author") or actor.label, updated_by=actor.label)
    session.add(item)
    await session.flush()
    record(session, actor, "import", "context_item", item.id, customer_id=customer_id,
           after={"kind": kind, "title": title, "source_ref": ref})
    report.counts[f"{kind} created"] += 1


async def _import_row(session, actor, customer_id, row, report) -> None:
    zid, kind, sub, value, notes = row["id"], row["type"], row.get("subtype", ""), row["value"], row.get("notes", "")
    if kind == "application":
        await _entity(session, actor, customer_id, "application", value, [], {
            "trust": v.IMPORT_APP_TRUST.get(sub or "whitelist"), "notes": notes}, report, zid)
    elif kind == "user":
        await _entity(session, actor, customer_id, "identity", value, [], {
            "identity_type": v.IMPORT_USER_TYPE.get(sub or "User"), "notes": notes}, report, zid)
    elif kind == "system":
        hosts, ips = _host_tokens(value)
        if sub == "IP" or (sub == "IVS" and not hosts):
            if not ips:
                report.skipped.append(f"{zid}: {sub} record without an IP address")
            for ip in ips:
                await _address(session, actor, customer_id, ip, "scanner" if sub == "IVS" else "other",
                               notes or value, report)
            return
        if not hosts:
            report.skipped.append(f"{zid}: system '{sub}' has no hostname (description only)")
            return
        role, crit = v.IMPORT_SYSTEM.get(sub or "Other", ("other", None))
        note = "\n".join(x for x in (value if value != hosts[0] else "", notes) if x)
        await _entity(session, actor, customer_id, "host", hosts[0], hosts[1:] + ips, {
            "asset_role": role, "criticality": crit, "notes": note}, report, zid)
    elif kind in ("important_note", "note", "case_note"):
        await _context(session, actor, customer_id, row, report)
    else:
        report.skipped.append(f"{zid}: unknown record type {kind!r}")


async def import_context(engine: AsyncEngine, actor: Actor, tenant_name: str, data: bytes | str, *,
                     mapping: dict[str, str] | None = None, apply: bool = False) -> ImportReport:
    rows = read_csv(data)
    report = ImportReport(applied=apply, rows=len(rows))
    try:
        async with scoped_session(engine, all_customers=True) as s:
            tenant = await s.scalar(select(Tenant).where(Tenant.name == tenant_name))
            if tenant is None:
                raise ImportError_(f"no tenant named {tenant_name!r}")
            customers = (await s.scalars(select(Customer).where(Customer.tenant_id == tenant.id))).all()
            by_name = {sc.name.strip().lower(): sc.id for sc in customers}
            by_external = {sc.external_id: sc.id for sc in customers}
            explicit = {k.strip().lower(): val.strip() for k, val in (mapping or {}).items()}
            for row in rows:
                client = row["client"].strip()
                if _truthy(row.get("deleted", "")) or row.get("approval", "approved") == "dismissed":
                    report.counts["skipped: deleted or dismissed at the source"] += 1
                    continue
                customer_id = (by_external.get(explicit[client.lower()]) if client.lower() in explicit
                            else by_name.get(client.lower()))
                if customer_id is None:
                    report.unmatched_clients[client or "(no client)"] += 1
                    continue
                try:
                    async with s.begin_nested():          # one bad row never spoils the others
                        await _import_row(s, actor, customer_id, row, report)
                except Exception as exc:  # noqa: BLE001 - reported per row
                    report.skipped.append(f"{row['id']}: {type(exc).__name__}: {str(exc)[:200]}")
            record(s, actor, "import_context" if apply else "import_context_dry_run", "tenant", tenant.id,
                   after={"rows": report.rows, "counts": dict(report.counts),
                          "unmatched_clients": len(report.unmatched_clients), "skipped": len(report.skipped)})
            if not apply:
                raise _Rollback
    except _Rollback:
        pass
    return report
