"""Directory sources: the contract every directory tool implements (docs/POSTURE_SCHEMA.md).

A directory source reads the CURRENT STATE of a customer's directory (AD, Entra ID, Azure RBAC) through the tool's
own API and returns canonical posture facts (schema masterblaster/schema/posture.yml). Everything after the pull is
shared and source-agnostic: snapshots, diffs into posture changes, guardrails, judging, severity, publishing
(posture.py), and the derived facts (privileged identities, domain controllers, Tier Zero).

Adding a directory tool = one adapter module that registers a ``DirectoryKind``: its settings, how to build a client,
and ``pull`` returning ``PullResult`` (facts in the schema). Its facts are validated here; invalid ones are dropped
and counted, never stored. (Directory tools are graph APIs, not events through the SIEM, so a mapping file cannot
express them: the adapter is the mapping.)
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from masterblaster.normalization import schema as sch

FACT_FIELDS = ("subject", "object", "subject_type", "object_type")


@dataclass(frozen=True)
class Fact:
    """One posture fact (a record of the posture schema, internal form): ``kind`` relation from ``subject`` to
    ``object`` (object '' for per-principal facts); every other schema field is an attribute (internal key)."""
    kind: str
    subject: str
    object: str
    subject_type: str | None = None          # host | identity | group | other
    object_type: str | None = None
    attrs: tuple = ()                        # sorted (key, value) pairs, hashable

    @property
    def attr_dict(self) -> dict[str, Any]:
        return dict(self.attrs)


@dataclass
class PullResult:
    facts: set[Fact] = field(default_factory=set)
    stats: dict[str, int] = field(default_factory=dict)
    server_version: str = ""
    covered: set[str] = field(default_factory=set)   # objects whose relationships were read (posture: coverage)


def to_record(f: Fact) -> dict[str, Any]:
    """Fact -> PUBLIC posture record (schema field names)."""
    back = {sch.internal_key(f.kind, n): n for n in sch.fields(f.kind)}
    rec = {n: getattr(f, n) for n in FACT_FIELDS if n in sch.fields(f.kind) and getattr(f, n) not in (None, "")}
    rec.update({back.get(k, k): v for k, v in f.attrs})
    return rec


def from_record(kind: str, rec: dict[str, Any]) -> Fact:
    """PUBLIC posture record -> Fact (e.g. records a source receives already in the schema)."""
    attrs = {sch.internal_key(kind, n): v for n, v in rec.items() if n not in FACT_FIELDS and v is not None}
    return Fact(kind, str(rec["subject"]), str(rec.get("object") or ""), rec.get("subject_type"),
                rec.get("object_type"), tuple(sorted(attrs.items())))


def problems(f: Fact) -> list[str]:
    if f.kind not in sch.kinds() or sch.namespace(f.kind) != "posture":
        return [f"{f.kind}: not a posture record kind"]
    return sch.validate(f.kind, to_record(f))


def checked(facts: set[Fact]) -> tuple[set[Fact], list[str]]:
    """The facts valid against the posture schema, and a sample of what was wrong with the others."""
    good, bad = set(), []
    for f in facts:
        errs = problems(f)
        if errs:
            bad.append(f"{f.kind} {f.subject!r}: {'; '.join(errs)}")
        else:
            good.add(f)
    return good, bad


@dataclass(frozen=True)
class DirectoryKind:
    """A registered directory tool. ``build(values, transport)`` -> client; ``pull(client, known_host=...,
    known_identity=..., stale_days=..., now=...)`` -> PullResult with posture-schema facts."""
    kind: str
    title: str
    public_settings: tuple[str, ...]
    secret_settings: tuple[str, ...]
    build: Callable[[dict[str, Any], Any], Any]
    pull: Callable[..., PullResult]


REGISTRY: dict[str, DirectoryKind] = {}


def register(kind: DirectoryKind) -> DirectoryKind:
    REGISTRY[kind.kind] = kind
    return kind
