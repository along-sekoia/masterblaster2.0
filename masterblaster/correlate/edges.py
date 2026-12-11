"""Observed access, judged: every host <-> account edge gets expected/unexpected (with the reason), impact components,
a severity hint, and an exclusion reason when it is noise for a blast radius (listed, never counted).

Exclusions: built-in and machine accounts; service accounts doing only service / batch logons; logons whose every
observed source is a scanner (a host labelled ``scanner`` or an address inside a ``scanner`` known address).
"""
from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from masterblaster.core.models import Alias, KnownAddress
from masterblaster.machine.canonical import decode_logon_types, logon_types_imply_cached_credential
from masterblaster.machine.models import HostAuthEdge

from .judge import BusinessView, Verdict, excluded_account, how_of


@dataclass
class EdgeVerdict:
    verdict: Verdict
    excluded: str | None
    how: set[str]
    cached_credentials: bool

    def as_dict(self) -> dict[str, Any]:
        return {**self.verdict.as_dict(), "excluded": self.excluded, "how": sorted(self.how),
                "cached_credentials": self.cached_credentials}


async def scanner_hosts(session: AsyncSession, view: BusinessView) -> set[uuid.UUID]:
    """Hosts that are scanners: labelled so, or holding an address inside a scanner range."""
    out = {eid for eid, lab in view.labels.items() if lab.entity_type == "host" and lab.asset_role == "scanner"}
    ranges = [ipaddress.ip_network(str(c)) for c in (await session.scalars(select(KnownAddress.cidr).where(
        KnownAddress.customer_id == view.customer_id, KnownAddress.kind == "scanner"))).all()]
    if ranges:
        for entity_id, ip in (await session.execute(select(Alias.entity_id, Alias.value_norm).where(
                Alias.customer_id == view.customer_id, Alias.entity_type == "host", Alias.alias_type == "ip"))).all():
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if any(addr in r for r in ranges if r.version == addr.version):
                out.add(entity_id)
    return out


@dataclass
class EdgeJudge:
    view: BusinessView
    scanners: set[uuid.UUID]
    sources: dict[tuple[uuid.UUID, uuid.UUID], set[uuid.UUID]]       # (host, identity) -> source hosts

    @classmethod
    async def load(cls, session: AsyncSession, view: BusinessView) -> EdgeJudge:
        sources: dict[tuple, set] = {}
        for dest, ident, src in (await session.execute(select(
                HostAuthEdge.dest_host_id, HostAuthEdge.identity_id, HostAuthEdge.source_host_id).where(
                HostAuthEdge.customer_id == view.customer_id))).all():
            sources.setdefault((dest, ident), set()).add(src)
        return cls(view, await scanner_hosts(session, view), sources)

    def edge(self, host_id: uuid.UUID, identity_id: uuid.UUID, account: str, logon_bits: int) -> EdgeVerdict:
        how = how_of(logon_bits)
        excluded = excluded_account(account)
        if not excluded and self.view.identity_type(identity_id) == "service_account" and how and how <= {
                "service", "batch"}:
            excluded = "service account, service logons only"
        srcs = self.sources.get((host_id, identity_id))
        if not excluded and srcs and srcs <= self.scanners:
            excluded = "only from scanners"
        if not excluded and host_id in self.scanners:
            excluded = "scanner host"
        verdict = self.view.access(identity_id, host_id, how=how)
        return EdgeVerdict(verdict, excluded, how, logon_types_imply_cached_credential(logon_bits))


def describe(account: str, logon_bits: int, ev: EdgeVerdict) -> str:
    """'jdoe@corp (remote interactive; UNEXPECTED)' - one stable line per edge for published events."""
    kinds = ", ".join(sorted(t.replace("_", " ").lower() for t in decode_logon_types(logon_bits))) or "unknown logon"
    flag = "excluded: " + ev.excluded if ev.excluded else ("expected" if ev.verdict.expected else "UNEXPECTED")
    return f"{account} ({kinds}; {flag})"
