"""Sekoia search-job events -> MasterBlaster canonical records (docs/TELEMETRY.md), the raw path.

Every stream is read through the source mappings (masterblaster/normalization/sources/*.yml; schema: identity.yml +
host.yml): each mapping names its search terms per stream, recognizes its events, and builds the records. Nothing
here knows a vendor. The endpoint mappings restate MasterBlaster 1.x's sekoia_common.py (built from real events);
tests prove the records equal what 1.x's mapper produced from the same event.

Facts the 1.x docstring established on a live tenant, which the mappings encode:
- the search API returns each event as a FLAT dict with dotted keys ({"process.parent.name": ...}), not nested JSON;
- intakes mix shapes under one ``event.category`` (or none): Microsoft Defender XDR is clean ECS; CrowdStrike Falcon
  puts process / network context on ``intrusion_detection`` or category-less "Vertex" events (its
  ``action.properties.LogonType`` there is a placeholder zero, not a logon);
- Entra sign-ins arrive through the dedicated Azure intake (``azuread.*``) or the generic Office 365 audit intake
  (``office365.*`` with ``service.name: AzureActiveDirectory``), the latter tagged ``authentication``.
"""
from __future__ import annotations

from typing import Any

from masterblaster.connectors.base import CanonicalStream
from masterblaster.normalization import mapping as idmap
from masterblaster.normalization.schema import classify_identity

SIEM = "sekoia"


def mappings(stream: str) -> tuple[idmap.SiemMapping, ...]:
    """Sources (masterblaster/normalization/sources/*.yml) with records read by this canonical stream on Sekoia."""
    return idmap.collected_with(SIEM, stream)


def stream_terms() -> dict[CanonicalStream, tuple[str, ...]]:
    """Every stream's search terms, from the mappings: one search job each, generic sources' terms first."""
    return {s: tuple(dict.fromkeys(t for m in mappings(str(s)) for t in m.terms(str(s))))
            for s in CanonicalStream if mappings(str(s))}


STREAM_TERMS = stream_terms()

classify_identity_alias = classify_identity          # 1.x common/resolve.py (moved to masterblaster.normalization)


def to_records(stream: CanonicalStream, term: str, ev: dict) -> list[dict[str, Any]]:
    """One Sekoia event (from the search job for ``term``; empty: any) -> the canonical records of this stream,
    through every mapping that reads it. A source with terms of its own reads only its own jobs' events, so an
    event two jobs return is never counted twice; a source without terms for the stream reads any of its jobs."""
    out: list[dict[str, Any]] = []
    for m in mappings(str(stream)):
        own = m.terms(str(stream))
        if term and own and term not in own:
            continue
        out += m.to_records(ev, m.kinds_in(str(stream)))
    return out


def identity_records(stream: str, ev: dict) -> list[dict[str, Any]]:
    """One event -> the canonical records this stream reads (every term)."""
    return to_records(CanonicalStream(stream), "", ev)
